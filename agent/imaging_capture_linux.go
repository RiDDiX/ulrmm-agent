// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type linuxSnapshots struct{}

func init() { snapshotProvider = linuxSnapshots{} }
func (linuxSnapshots) Reap(ctx context.Context, a *Agent) error {
	return reapRecords(ctx, a, dropLinux)
}

type linuxDevice struct {
	Path, Type, FSType, UUID, Label, PartUUID, PKName string
	Size, Start                                       int64
	Logical                                           int64 `json:"log-sec"`
	Physical                                          int64 `json:"phy-sec"`
	Mountpoints                                       []string
	Children                                          []linuxDevice
}

func deviceInventory(ctx context.Context, path string) (linuxDevice, error) {
	var devices struct{ Blockdevices []linuxDevice }
	if !strings.HasPrefix(filepath.Clean(path), "/dev/") {
		return linuxDevice{}, errors.New("select a block device under /dev")
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode()&os.ModeDevice == 0 || fi.Mode()&os.ModeCharDevice != 0 {
		return linuxDevice{}, fmt.Errorf("not a block device: %s", path)
	}
	s, err := captureCommand(ctx, "lsblk", "-Jbp", "--tree", "-o", "PATH,PKNAME,TYPE,FSTYPE,UUID,LABEL,SIZE,START,LOG-SEC,PHY-SEC,PARTUUID,MOUNTPOINTS", "--", path)
	if err != nil {
		return linuxDevice{}, err
	}
	if err = json.Unmarshal([]byte(s), &devices); err != nil || len(devices.Blockdevices) != 1 || devices.Blockdevices[0].Size <= 0 {
		return linuxDevice{}, fmt.Errorf("ambiguous device inventory for %s", path)
	}
	return devices.Blockdevices[0], nil
}
func (d linuxDevice) mounted() bool {
	if slices.ContainsFunc(d.Mountpoints, func(s string) bool { return s != "" }) {
		return true
	}
	return slices.ContainsFunc(d.Children, func(c linuxDevice) bool { return c.mounted() })
}
func linuxMeta(file string, info fs.FileInfo, h *tar.Header) (string, error) {
	st := info.Sys().(*syscall.Stat_t)
	h.AccessTime = time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec))
	h.ChangeTime = time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	attrs, e := linuxXattrs(func(b []byte) (int, error) { return unix.Llistxattr(file, b) }, func(k string, b []byte) (int, error) { return unix.Lgetxattr(file, k, b) })
	h.PAXRecords = attrs
	if st.Nlink > 1 {
		return fmt.Sprintf("%d:%d", st.Dev, st.Ino), e
	}
	return "", e
}
func linuxLV(ctx context.Context, device string) (map[string]string, error) {
	s, e := captureCommand(ctx, "lvs", "--reportformat", "json", "--units", "b", "--nosuffix", "-o", "vg_name,lv_name,lv_uuid,lv_attr,lv_tags,origin,pool_lv,vg_free,segtype", "--", device)
	if e != nil {
		return nil, e
	}
	var list struct {
		Report []struct{ LV []map[string]string }
	}
	if json.Unmarshal([]byte(s), &list) != nil || len(list.Report) != 1 || len(list.Report[0].LV) != 1 {
		return nil, errors.New("ambiguous logical volume")
	}
	return list.Report[0].LV[0], nil
}

func dropLinux(ctx context.Context, a *Agent, s snapshotRecord) error {
	unsafe := errors.New("refusing to remove an unowned snapshot")
	if !snapshotTag.MatchString(s.ID) {
		return unsafe
	}
	if s.Mount != "" {
		if s.Mount != filepath.Join(a.captureDir(), s.ID) {
			return unsafe
		}
		if _, e := os.Lstat(s.Mount); e == nil {
			if _, e = captureCommand(ctx, "mountpoint", "-q", s.Mount); e == nil {
				if _, e = captureCommand(ctx, "umount", "--", s.Mount); e != nil {
					return e
				}
			}
			if e = os.Remove(s.Mount); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	switch s.Kind {
	case "lvm":
		if filepath.Base(s.Target) != s.ID || !strings.HasPrefix(s.Target, "/dev/") {
			return unsafe
		}
		lv, err := linuxLV(ctx, s.Target)
		if err != nil {
			if _, missing := os.Stat(s.Target); os.IsNotExist(missing) && strings.Contains(err.Error(), "Failed to find logical volume") {
				return removeRecord(a, s)
			}
			return err
		}
		if lv["origin"] != s.Origin || s.Origin == "" || !slices.Contains(strings.Split(lv["lv_tags"], ","), s.ID) {
			return unsafe
		}
		if _, err = captureCommand(ctx, "lvremove", "-f", "--", s.Target); err != nil {
			return err
		}
	case "btrfs":
		var current unix.Statfs_t
		if err := unix.Statfs(s.Origin, &current); err != nil {
			return err
		}
		if uint32(current.Type) != unix.BTRFS_SUPER_MAGIC || s.FSID != fmt.Sprint(current.Fsid) {
			return errors.New("Btrfs source not mounted at its original subvolume, retaining recovery record")
		}
		if s.Target != filepath.Join(s.Origin, s.ID) {
			return unsafe
		}
		if info, e := os.Lstat(s.Target); e == nil {
			if !info.IsDir() {
				return unsafe
			}
			ro, e := captureCommand(ctx, "btrfs", "property", "get", "-ts", s.Target, "ro")
			if e != nil || ro != "ro=true" {
				return unsafe
			}
			if _, e = captureCommand(ctx, "btrfs", "subvolume", "delete", s.Target); e != nil {
				return e
			}
		} else if !os.IsNotExist(e) {
			return e
		}
	case "zfs":
		if s.Target != s.Origin+"@"+s.ID || strings.HasPrefix(s.Origin, "-") {
			return unsafe
		}
		tag, e := captureCommand(ctx, "zfs", "get", "-H", "-o", "value", "org.ulrmm:owner", s.Target)
		if e != nil && strings.Contains(e.Error(), "does not exist") {
			return removeRecord(a, s)
		}
		if e != nil || tag != s.ID {
			return unsafe
		}
		if _, e = captureCommand(ctx, "zfs", "destroy", s.Target); e != nil {
			return e
		}
	case "blksnap":
		if err := destroyBlksnap(ctx, a, s); err != nil {
			return err
		}
	default:
		return unsafe
	}
	return removeRecord(a, s)
}

// The watchdog owns both operations. Closing the pipe, losing the agent
// or hitting the deadline thaws the volume independently of Go defers.
func startFreeze(ctx context.Context, mount string) (func() error, error) {
	if mount == "" || mount == "/" || !filepath.IsAbs(mount) {
		return nil, errors.New("explicit fsfreeze requires a dedicated non-root mount")
	}
	var root, dev unix.Stat_t
	if unix.Stat("/", &root) != nil || unix.Stat(mount, &dev) != nil || root.Dev == dev.Dev {
		return nil, errors.New("refusing to freeze the system filesystem")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd := exec.Command("bash", "-ec", `set -eu
timeout -k 5s 15s fsfreeze --freeze "$1"
trap 'fsfreeze --unfreeze "$1"' EXIT
echo frozen
read -r -t 45 _`, "ulrmm-freeze", mount)
	in, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		in.Close()
		return nil, e
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	var b [7]byte
	if _, e = io.ReadFull(out, b[:]); e != nil || string(b[:]) != "frozen\n" {
		in.Close()
		return nil, errors.Join(errors.New("fsfreeze failed"), cmd.Wait())
	}
	deadline := time.Now().Add(35 * time.Second)
	return sync.OnceValue(func() error {
		_, e := io.WriteString(in, "thaw\n")
		in.Close()
		err := errors.Join(e, cmd.Wait())
		if time.Now().After(deadline) {
			return errors.Join(err, errors.New("quiesce deadline exceeded, snapshot rejected"))
		}
		return err
	}), nil
}
func frozen(ctx context.Context, mount string, fn func(context.Context) error) (err error) {
	thaw, e := startFreeze(ctx, mount)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, thaw()) }()
	snapshotCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	return fn(snapshotCtx)
}

// A bounded live read is opt-in. If the watchdog thaws the volume before
// EOF, the run cannot publish a mixed-time view, even after a network stall.
func freezeLive(ctx context.Context, r *imagingRun, v *captureView, mount string) error {
	var dst, src unix.Stat_t
	if unix.Stat(filepath.Dir(r.a.backupSpool()), &dst) != nil || unix.Stat(mount, &src) != nil || src.Dev == dst.Dev {
		return errors.New("a live freeze requires a separate filesystem for the backup cache")
	}
	r.warn("other", "No snapshot provider. Quiesced live read limited to 35 seconds.")
	thaw, e := startFreeze(ctx, mount)
	if e != nil {
		return e
	}
	v.metrics.Engine = "fsfreeze"
	v.metrics.Consistency = "quiesced"
	v.metrics.Reason = "No snapshot backend, bounded quiesced live read."
	v.validate = thaw
	v.onClose(thaw)
	return nil
}
func lvSnapshot(ctx context.Context, r *imagingRun, v *captureView, o captureOptions, device, root, fsType string) (string, error) {
	lv, err := linuxLV(ctx, device)
	if err != nil {
		return "", err
	}
	s := newRecord("lvm")
	s.Origin = lv["lv_name"]
	s.Target = filepath.Join("/dev", lv["vg_name"], s.ID)
	if o.Mode == "files" {
		s.Mount = filepath.Join(r.a.captureDir(), s.ID)
	}
	v.layout["lv"] = lv
	args := []string{"-s", "-n", s.ID, "--addtag", s.ID, "-pr", "--monitor", "n"}
	v.metrics.Engine = "lvm-thin"
	if lv["segtype"] == "thin" {
		args = append(args, "-kn", "-ay")
	} else {
		v.metrics.Engine = "lvm"
		free, e := strconv.ParseFloat(lv["vg_free"], 64)
		if e != nil || o.SnapshotMiB < 16 || int64(free) < int64(o.SnapshotMiB)<<20 {
			return "", errors.New("insufficient LVM free extents for snapshot")
		}
		args = append(args, "-L", strconv.Itoa(o.SnapshotMiB)+"M")
	}
	if err = s.save(r.a); err != nil {
		return "", err
	}
	create := func(c context.Context) error {
		_, e := captureCommand(c, "lvcreate", append(args, "--", device)...)
		return e
	}
	if o.Freeze {
		err = frozen(ctx, root, create)
	} else {
		err = create(ctx)
	}
	v.onClose(func() error { return dropLinux(context.Background(), r.a, s) })
	if err != nil {
		return "", err
	}
	if o.Freeze {
		v.metrics.Consistency = "quiesced"
	}
	if s.Mount == "" {
		return s.Target, nil
	}
	if err = os.Mkdir(s.Mount, 0700); err != nil {
		return "", err
	}
	opts := "ro,nodev,nosuid,noexec"
	switch fsType {
	case "xfs":
		opts += ",nouuid,norecovery"
	case "ext3", "ext4":
		opts += ",noload"
	}
	if _, err = captureCommand(ctx, "mount", "-o", opts, "--", s.Target, s.Mount); err != nil {
		return "", err
	}
	return s.Mount, nil
}

type treeDiff struct {
	fs, root, device, target, state string
}

var btrfsGeneration = regexp.MustCompile(`(?m)^\s*Generation:\s*([0-9]+)`)

func (d treeDiff) Changes(ctx context.Context, v *captureView) (string, error) {
	var prev struct {
		Generation int64
		UUID       string
	}
	b, _ := os.ReadFile(d.state)
	_ = json.Unmarshal(b, &prev)
	if d.fs == "btrfs" {
		info, e := captureCommand(ctx, "btrfs", "subvolume", "show", d.target)
		if e != nil {
			return "", e
		}
		gen := btrfsGeneration.FindStringSubmatch(info)
		parent := regexp.MustCompile(`Parent UUID:\s+([a-f0-9-]+)`).FindStringSubmatch(info)
		if len(gen) != 2 || len(parent) != 2 || number(gen[1]) <= 0 {
			return "", errors.New("missing Btrfs snapshot generation")
		}
		current := number(gen[1])
		id := parent[1]
		v.onSuccess(func() error { return saveState(d.state, map[string]any{"Generation": current, "UUID": id}) })
		if prev.Generation < 1 || prev.Generation > current || prev.UUID != id {
			return "", errors.New("no matching Btrfs parent generation")
		}
		diff, e := captureCommand(ctx, "btrfs", "subvolume", "find-new", d.target, strconv.FormatInt(prev.Generation, 10))
		if e != nil {
			return "", e
		}
		v.layout["changed_extents"] = strings.Count(diff, " extent ")
		v.layout["parent_generation"] = prev.Generation
		return "btrfs_diff", nil
	}
	// A ZFS bookmark alone cannot be passed to zfs diff. Never delete
	// administrator-owned snapshots used as reference points.
	snaps, e := captureCommand(ctx, "zfs", "list", "-H", "-d", "1", "-t", "snapshot", "-o", "name", "-s", "creation", d.device)
	if e != nil {
		return "", e
	}
	previous := ""
	for _, name := range strings.Split(snaps, "\n") {
		if name == d.target {
			break
		}
		if strings.HasPrefix(name, d.device+"@") {
			previous = name
		}
	}
	if previous == "" {
		return "", errors.New("no retained ZFS reference snapshot")
	}
	diff, e := captureCommand(ctx, "zfs", "diff", "-H", previous, d.target)
	if e != nil {
		return "", e
	}
	v.layout["reference"] = previous
	v.layout["changed_paths"] = strings.Count(diff, "\n")
	if diff != "" {
		v.layout["changed_paths"] = strings.Count(diff, "\n") + 1
	}
	return "zfs_diff", nil
}

func linuxTree(ctx context.Context, r *imagingRun, v *captureView, o captureOptions) (string, error) {
	abs, err := filepath.EvalSymlinks(o.Source)
	if err != nil || !filepath.IsAbs(abs) {
		return "", errors.New("select an existing absolute file or directory")
	}
	s, e := captureCommand(ctx, "findmnt", "-J", "-T", abs, "-o", "TARGET,SOURCE,FSTYPE,FSROOT")
	if e != nil {
		return "", e
	}
	var list struct {
		Filesystems []struct{ Target, Source, FSType, FSRoot string }
	}
	if json.Unmarshal([]byte(s), &list) != nil || len(list.Filesystems) != 1 {
		return "", errors.New("cannot identify the source mount")
	}
	mount := list.Filesystems[0]
	root, device, kind := mount.Target, strings.Split(mount.Source, "[")[0], mount.FSType
	if kind == "btrfs" {
		// Subvolumes are not recursively captured by their parent snapshot.
		for dir := abs; ; dir = filepath.Dir(dir) {
			var st unix.Stat_t
			if e := unix.Stat(dir, &st); e != nil {
				return "", e
			}
			if st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Ino == 256 {
				root = dir
				break
			}
			if dir == root || dir == "/" {
				return "", errors.New("cannot locate the Btrfs subvolume root")
			}
		}
		if info, e := os.Stat(abs); e == nil && info.IsDir() {
			children, e := captureCommand(ctx, "btrfs", "subvolume", "list", "-o", abs)
			if e != nil {
				return "", e
			}
			if children != "" {
				r.warn("other", "Nested Btrfs subvolumes require separate backup sources.")
			}
		}
	}
	rel, e := filepath.Rel(root, abs)
	if e != nil || !filepath.IsLocal(rel) {
		return "", errors.New("invalid mount-relative path")
	}
	v.layout["filesystem"] = kind
	v.layout["mount"] = root
	var view string
	switch kind {
	case "btrfs", "zfs":
		if o.Freeze {
			return "", errors.New("fsfreeze would block native subvolume snapshots; use application hooks")
		}
		rec := newRecord(kind)
		v.metrics.Engine = kind
		if kind == "btrfs" {
			var st unix.Statfs_t
			if e = unix.Statfs(root, &st); e != nil {
				return "", e
			}
			rec.FSID = fmt.Sprint(st.Fsid)
			rec.Origin = root
			rec.Target = filepath.Join(root, rec.ID)
			view = rec.Target
		} else {
			if strings.HasPrefix(device, "-") || strings.Contains(device, "@") {
				return "", errors.New("invalid ZFS dataset")
			}
			rec.Origin = device
			rec.Target = device + "@" + rec.ID
			view = filepath.Join(root, ".zfs", "snapshot", rec.ID)
		}
		if e = rec.save(r.a); e != nil {
			return "", e
		}
		if kind == "btrfs" {
			_, e = captureCommand(ctx, "btrfs", "subvolume", "snapshot", "-r", root, rec.Target)
		} else {
			_, e = captureCommand(ctx, "zfs", "snapshot", "-o", "org.ulrmm:owner="+rec.ID, rec.Target)
		}
		v.onClose(func() error { return dropLinux(context.Background(), r.a, rec) })
		if e != nil {
			return "", e
		}
		v.track(ctx, treeDiff{kind, root, device, rec.Target, stateName(r.a, kind+":"+root)})
	default:
		d, probe := deviceInventory(ctx, device)
		if probe == nil {
			v.layout["device"] = d
			linuxStack(ctx, v, d)
		}
		if probe == nil && d.Type == "lvm" {
			view, e = lvSnapshot(ctx, r, v, o, device, root, kind)
			if e != nil {
				return "", e
			}
			if mount.FSRoot != "/" {
				view = filepath.Join(view, mount.FSRoot)
			}
		} else {
			if o.Freeze {
				if e := freezeLive(ctx, r, v, root); e != nil {
					return "", e
				}
				return abs, nil
			}
			v.metrics.Engine = "live"
			v.metrics.Consistency = "live_unquiesced"
			v.metrics.Reason = "No snapshot backend. Reading live files and checking for mutations."
			r.warn("other", v.metrics.Reason)
			view = root
		}
	}
	return filepath.Join(view, rel), nil
}

func linuxStack(ctx context.Context, v *captureView, d linuxDevice) {
	if d.Type == "lvm" || d.FSType == "LVM2_member" {
		if _, done := v.layout["lvm:"+d.Path]; done {
			return
		}
		tool := "lvs"
		if d.FSType == "LVM2_member" {
			tool = "pvs"
		}
		vg, e := captureCommand(ctx, tool, "--noheadings", "-o", "vg_name", "--", d.Path)
		if e != nil || vg == "" || strings.ContainsAny(vg, " \n") {
			return
		}
		v.layout["lvm:"+d.Path] = vg
		if d.Type == "lvm" {
			// The same LV may span multiple physical volumes. Walk its inverse
			// tree to retain the mapping of a LUKS-backed PV as well.
			out, err := captureCommand(ctx, "lsblk", "-Jbps", "--tree", "-o", "PATH,TYPE,FSTYPE,UUID", "--", d.Path)
			var inv struct{ Blockdevices []linuxDevice }
			if err == nil && json.Unmarshal([]byte(out), &inv) == nil {
				var walk func(linuxDevice)
				walk = func(node linuxDevice) {
					if node.Type == "crypt" && len(node.Children) == 1 {
						node.PKName = node.Children[0].Path
						linuxStack(ctx, v, node)
					}
					for _, parent := range node.Children {
						walk(parent)
					}
				}
				for _, node := range inv.Blockdevices {
					walk(node)
				}
			}
		}
		for _, cmd := range [][]string{{"pvs", "pv_name,pv_uuid,vg_name,pv_size"}, {"vgs", "vg_name,vg_uuid,vg_size,vg_extent_size"}, {"lvs", "lv_name,lv_uuid,vg_name,lv_size,segtype,devices"}} {
			out, err := captureCommand(ctx, cmd[0], "--reportformat", "json", "--units", "b", "--nosuffix", "-o", cmd[1], "-S", "vg_name="+vg)
			if err == nil && json.Valid([]byte(out)) {
				v.layout[cmd[0]+":"+vg] = json.RawMessage(out)
			}
		}
	}
	if strings.HasPrefix(d.Type, "raid") || d.FSType == "linux_raid_member" {
		op := "--detail"
		if d.FSType == "linux_raid_member" {
			op = "--examine"
		}
		if out, e := captureCommand(ctx, "mdadm", op, "--export", d.Path); e == nil {
			v.layout["mdadm:"+d.Path] = out
		}
	}
	if d.Type == "crypt" || d.FSType == "crypto_LUKS" {
		path := d.Path
		if d.Type == "crypt" && d.PKName != "" {
			path = d.PKName
		}
		if uuid, e := captureCommand(ctx, "cryptsetup", "luksUUID", path); e == nil {
			header := map[string]any{"uuid": uuid, "device": path, "mapping": d.Path}
			if out, e := captureCommand(ctx, "cryptsetup", "luksDump", path); e == nil {
				for _, line := range strings.Split(out, "\n") {
					key, value, _ := strings.Cut(strings.TrimSpace(line), ":")
					switch key {
					case "Version", "Metadata area", "Keyslots area", "Payload offset", "Cipher name", "Cipher mode", "cipher", "sector", "offset":
						header[key] = strings.TrimSpace(value)
					}
				}
			}
			v.layout["luks:"+path] = header
		}
	}
}

func linuxImage(ctx context.Context, r *imagingRun, v *captureView, o captureOptions) error {
	d, err := deviceInventory(ctx, o.Source)
	if err != nil {
		return err
	}
	linuxStack(ctx, v, d)
	if o.Encryption == "raw_encrypted" && d.Type == "crypt" {
		d, err = deviceInventory(ctx, d.PKName)
		if err != nil {
			return fmt.Errorf("cannot locate encrypted container: %w", err)
		}
	} else if o.Encryption != "raw_encrypted" && d.FSType == "crypto_LUKS" {
		if len(d.Children) != 1 || d.Children[0].Type != "crypt" {
			return errors.New("LUKS container locked: unlock it or select raw_encrypted")
		}
		d = d.Children[0]
		linuxStack(ctx, v, d)
	}
	if o.Mode == "partition" && (d.Type == "disk" || len(d.Children) > 0 && d.Children[0].Type == "part") {
		return errors.New("select a single partition or logical volume")
	}
	if o.Mode == "disk" && d.Type != "disk" && d.Type != "loop" && d.Type != "mpath" {
		return errors.New("select an entire physical disk or use partition mode")
	}
	v.layout["device"] = d
	v.layout["physical_sector_size"] = d.Physical
	v.layout["size"], v.layout["sector_size"] = d.Size, d.Logical
	v.layout["encryption_mode"] = o.Encryption
	device := d.Path
	v.metrics.Engine = "offline"
	if d.Type == "lvm" {
		mount := ""
		if len(d.Mountpoints) > 0 {
			mount = d.Mountpoints[0]
		}
		device, err = lvSnapshot(ctx, r, v, o, device, mount, d.FSType)
		if err != nil {
			return err
		}
	} else if d.mounted() {
		if _, e := os.Stat("/dev/blksnap-control"); e == nil && r.a.stageTwoAllowed() {
			device, err = takeBlksnap(ctx, r, v, o, device)
		} else if o.Mode == "partition" && o.Freeze && len(d.Mountpoints) == 1 && len(d.Children) == 0 {
			err = freezeLive(ctx, r, v, d.Mountpoints[0])
		} else {
			return errors.New("mounted block source without blksnap or LVM: select a dedicated partition with fsfreeze or use offline capture")
		}
		if err != nil {
			return err
		}
	}
	f, err := os.Open(device)
	if err != nil {
		return err
	}
	v.onClose(f.Close)
	var free freeRanges
	add := func(dev linuxDevice, path string, offset int64) {
		linuxStack(ctx, v, dev)
		if o.Encryption == "raw_encrypted" || v.metrics.Engine == "blksnap" {
			return
		}
		// An active XFS log can contain allocations not yet reflected in
		// the on-disk free-space btrees. A live LV snapshot without a
		// preceding freeze must retain those sectors for journal replay.
		if dev.FSType == "xfs" && dev.mounted() && !o.Freeze {
			v.metrics.Reason = "XFS snapshot without fsfreeze. Reading all blocks for journal replay."
			return
		}
		ranges, e := linuxBitmap(ctx, path, dev.FSType, offset, dev.Size)
		if e != nil {
			v.metrics.Reason = fmt.Sprintf("%s: RAW fallback: %v", path, e)
			r.logf("%s", v.metrics.Reason)
			return
		}
		free = append(free, ranges...)
		v.metrics.Mode = "bitmap_hash"
	}
	if o.Mode == "disk" {
		regions, e := diskLayout(f, d.Size, d.Logical, v.layout)
		if e != nil {
			return e
		}
		for _, child := range d.Children {
			if child.Type != "part" {
				continue
			}
			offset := child.Start * 512
			if slices.ContainsFunc(regions, func(part diskRegion) bool { return part.Offset == offset && part.Size == child.Size }) {
				add(child, child.Path, offset)
			}
		}
		if len(regions) == 0 {
			add(d, device, 0)
		}
	} else {
		add(d, device, 0)
	}
	free, err = free.checked(0, d.Size)
	if err != nil {
		return err
	}
	v.Reader = &bitmapStream{disk: f, size: d.Size, bitmap: free, run: r}
	return nil
}
func (linuxSnapshots) Snapshot(ctx context.Context, r *imagingRun, o captureOptions) (*captureView, error) {
	v := newView(o)
	if o.Mode != "files" {
		return v, linuxImage(ctx, r, v, o)
	}
	root, e := linuxTree(ctx, r, v, o)
	if e != nil {
		return v, e
	}
	if v.metrics.Engine == "live" || v.metrics.Engine == "fsfreeze" {
		// Match snapshot scope. Do not descend into other mounts (including
		// procfs, device trees, bind mounts or remote filesystems).
		mounts, e := os.ReadFile("/proc/self/mountinfo")
		if e != nil {
			return v, e
		}
		unescape := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\")
		for _, line := range strings.Split(string(mounts), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			if rel, e := filepath.Rel(root, unescape.Replace(fields[4])); e == nil && rel != "." && filepath.IsLocal(rel) {
				o.omit = append(o.omit, rel)
			}
		}
	}
	v.archive(ctx, root, o, linuxMeta)
	return v, nil
}

func destroyBlksnap(ctx context.Context, a *Agent, s snapshotRecord) error {
	if !linuxUUIDPattern.MatchString(s.Target) {
		return errors.New("invalid blksnap reference")
	}
	ids, e := captureCommand(ctx, "blksnap", "snapshot_collect")
	if e != nil {
		return e
	}
	if strings.Contains(ids, s.Target) {
		if _, e = captureCommand(ctx, "blksnap", "snapshot_destroy", "--id", s.Target); e != nil {
			return e
		}
	}
	if e = os.Remove(filepath.Join(a.captureDir(), s.ID+".diff")); os.IsNotExist(e) {
		return nil
	}
	return e
}

func takeBlksnap(ctx context.Context, r *imagingRun, v *captureView, o captureOptions, device string) (string, error) {
	dir := r.a.captureDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	s := newRecord("blksnap")
	s.Origin = device
	limit := int64(o.SnapshotMiB) << 20
	var st unix.Statfs_t
	if unix.Statfs(dir, &st) != nil || limit <= 0 || uint64(limit+(256<<20)) > st.Bavail*uint64(st.Bsize) {
		return "", errors.New("insufficient free space for blksnap difference area")
	}
	if _, err := captureCommand(ctx, "blksnap", "cbtinfo", "--device", device); err != nil {
		if _, err = captureCommand(ctx, "blksnap", "attach", "--device", device); err != nil {
			return "", err
		}
	}
	out, e := captureCommand(ctx, "blksnap", "snapshot_create", "--device", device, "--file", filepath.Join(dir, s.ID+".diff"), "--limit", strconv.FormatInt(limit, 10))
	if e != nil {
		return "", e
	}
	s.Target = out
	if !linuxUUIDPattern.MatchString(out) {
		return "", errors.New("unexpected blksnap snapshot identifier")
	}
	v.onClose(func() error { return dropLinux(context.Background(), r.a, s) })
	if e = s.save(r.a); e != nil {
		return "", e
	}
	if _, e = captureCommand(ctx, "blksnap", "snapshot_take", "--id", out); e != nil {
		return "", e
	}
	v.metrics.Engine = "blksnap"
	v.track(ctx, blksnapChanges{device, stateName(r.a, "blksnap:"+device)})
	v.validate = func() error {
		code, err := captureCommand(ctx, "blksnap", "snapshot_info", "--device", device, "--field", "error_code")
		if err != nil {
			return err
		}
		if code != "0" {
			return fmt.Errorf("blksnap snapshot error: %s", code)
		}
		return nil
	}
	image, e := captureCommand(ctx, "blksnap", "snapshot_info", "--device", device, "--field", "image")
	if e != nil {
		return "", e
	}
	if !strings.HasPrefix(image, "/dev/") {
		image = "/dev/" + image
	}
	if _, e = deviceInventory(ctx, image); e != nil {
		return "", e
	}
	return image, nil
}

type blksnapChanges struct{ device, state string }
type blksnapCursor struct {
	Generation                         string
	Change, Count, BlockSize, Capacity int64
}

func parseBlksnap(info string) (blksnapCursor, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = v
		}
	}
	c := blksnapCursor{fields["generation_id"], number(fields["changes_number"]), number(fields["block_count"]), number(fields["block_size"]), number(fields["device_capacity"])}
	if !linuxUUIDPattern.MatchString(c.Generation) || c.Change < 1 || c.Change > 255 || c.Count <= 0 || c.Count > 32<<20 || c.BlockSize < 512 || c.Capacity <= 0 {
		return c, errors.New("invalid or oversized blksnap change map")
	}
	return c, nil
}
func (b blksnapChanges) Changes(ctx context.Context, v *captureView) (string, error) {
	info, e := captureCommand(ctx, "blksnap", "cbtinfo", "--device", b.device)
	if e != nil {
		return "", e
	}
	c, e := parseBlksnap(info)
	if e != nil {
		return "", e
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// Preserve all byte values, including leading and trailing whitespace.
	raw, e := boundedOutput(exec.CommandContext(ctx, "blksnap", "readcbtmap", "--device", b.device, "--file", "/dev/stdout"), c.Count)
	if e != nil || int64(len(raw)) != c.Count {
		return "", errors.New("incomplete blksnap change map")
	}
	var prev blksnapCursor
	data, _ := os.ReadFile(b.state)
	_ = json.Unmarshal(data, &prev)
	v.layout["cbt_info"] = c
	v.onSuccess(func() error { return saveState(b.state, c) })
	if prev.Generation != c.Generation || prev.Change <= 0 || prev.Change >= c.Change || prev.BlockSize != c.BlockSize || prev.Count != c.Count || prev.Capacity != c.Capacity {
		return "", errors.New("no continuous blksnap generation, reading the complete snapshot")
	}
	changed := 0
	for _, n := range raw {
		if int64(n) >= prev.Change {
			changed++
		}
	}
	v.layout["changed_blocks"] = changed
	return "blksnap", nil
}
