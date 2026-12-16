// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

const blockSize = 2 << 20

type config struct {
	Server, Profile, Pin, Token string
	Session                     bool
}
type options struct {
	Device, MAC                  string
	Delta, Unattended, Universal bool
	FullFallback                 bool   `json:"full_fallback"`
	Root                         int    `json:"root_partition"`
	EFI                          int    `json:"efi_partition"`
	Windows                      string `json:"windows_volume"`
	Mapping, Drivers             map[string]string
	Services                     []string
}
type manifest struct {
	ID, Ticket, Firmware string
	Settings             options
	Block                int `json:"block_size"`
	Size                 int64
	Sector               int64 `json:"sector_size"`
	Partitions           []struct {
		Name         string
		Offset, Size int64
	}
}
type stats struct {
	OK       bool  `json:"ok"`
	Compared int64 `json:"blocks_compared"`
	Skipped  int64 `json:"blocks_matched_skipped"`
	Written  int64 `json:"blocks_written"`
	Saved    int64 `json:"bytes_written_saved"`
	Duration int64 `json:"restore_duration_ms"`
}
type session struct {
	url, key, mac string
	client        *http.Client
	// the backoff budget for network errors, 5xx and 429, its first delay,
	// and the poll interval while the backup key is locked (423)
	retryFor, retryBase, lockPoll time.Duration
}
type answer struct {
	code   int
	header http.Header
	body   []byte
}

var errPin = errors.New("certificate pin mismatch")

func checksum(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func pinned(cfg config) (*session, error) {
	u, e := url.Parse(cfg.Server)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || !regexp.MustCompile("^[0-9a-f-]{36}$").MatchString(cfg.Profile) || len(cfg.Pin) != 64 || len(cfg.Token) < 32 {
		return nil, errors.New("invalid pairing configuration")
	}
	// The recovery environment has no system CA store. Authenticate the exact
	// leaf pinned by the administrator before sending any pairing material.
	tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) < 1 || checksum(cs.PeerCertificates[0].Raw) != cfg.Pin {
			return errPin
		}
		return nil
	}}
	return &session{url: cfg.Server + "/imaging/recovery/media/" + cfg.Profile + "/", key: cfg.Token, client: &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: tc}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		retryFor: 10 * time.Minute, retryBase: time.Second, lockPoll: 10 * time.Second}, nil
}

// request reads an answer of at most limit bytes; one byte more marks it too long.
func (s *session) request(op, hash string, body []byte, limit int64) (answer, error) {
	method, payload := "GET", io.Reader(nil)
	if body != nil {
		method, payload = "POST", bytes.NewReader(body)
	}
	r, e := http.NewRequest(method, s.url+op, payload)
	if e != nil {
		return answer{}, e
	}
	header := "X-Recovery-Session"
	if op == "open/" {
		header = "X-Recovery-Token"
	}
	r.Header.Set(header, s.key)
	r.Header.Set("X-Recovery-MAC", s.mac)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if hash != "" {
		r.Header.Set("X-Block-SHA256", hash)
	}
	resp, e := s.client.Do(r)
	if e != nil {
		return answer{}, e
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	return answer{resp.StatusCode, resp.Header, data}, e
}

// fetch repeats a request the server can answer later: network errors, 5xx
// and 429 with backoff for about retryFor, 423 (the backup key is locked on
// the server) every lockPoll without limit. Each open/ that reaches the
// server may spend a token use, so open/ repeats only on 423 and 429.
func (s *session) fetch(op, hash string, body []byte, limit int64) (answer, error) {
	var deadline time.Time
	delay, locked := s.retryBase, false
	for {
		a, e := s.request(op, hash, body, limit)
		if e == nil && a.code == http.StatusLocked {
			if !locked {
				fmt.Println("The backup key is locked on the server. Unlock it again in the dashboard, the restore then continues.")
			}
			locked, deadline, delay = true, time.Time{}, s.retryBase
			time.Sleep(s.lockPoll)
			continue
		}
		if a.code != http.StatusTooManyRequests && (op == "open/" || errors.Is(e, errPin) || e == nil && a.code < 500) {
			if locked {
				fmt.Println("Backup key unlocked, the restore continues.")
			}
			return a, e
		}
		if deadline.IsZero() {
			deadline = time.Now().Add(s.retryFor)
		}
		if time.Now().After(deadline) {
			if e == nil {
				e = fmt.Errorf("server answered %d", a.code)
			}
			return a, fmt.Errorf("%s unavailable for %v: %w", op, s.retryFor, e)
		}
		time.Sleep(delay)
		delay = min(2*delay, 30*time.Second)
	}
}

func (s *session) open(useSession bool) (manifest, error) {
	op := "open/"
	if useSession {
		op = "manifest/"
	}
	var m manifest
	interfaces, e := net.Interfaces()
	if e != nil {
		return m, e
	}
	macs := []string{}
	for _, nic := range interfaces {
		if len(nic.HardwareAddr) == 6 && nic.Flags&net.FlagUp != 0 {
			macs = append(macs, strings.ReplaceAll(nic.HardwareAddr.String(), ":", ""))
		}
	}
	if len(macs) == 0 {
		macs = append(macs, "")
	}
	for _, mac := range macs {
		s.mac = mac
		a, e := s.fetch(op, "", nil, 2<<20)
		if e != nil {
			return m, e
		}
		if a.code == 403 {
			continue
		}
		if a.code != 200 {
			return m, fmt.Errorf("pairing refused (%d)", a.code)
		}
		if e = json.Unmarshal(a.body, &m); e != nil {
			return m, e
		}
		if len(m.Ticket) < 32 || m.Block != blockSize || (m.Sector != 512 && m.Sector != 4096) || m.Size < m.Sector*2 || m.Size%m.Sector != 0 || len(m.Partitions) == 0 || m.Settings.MAC != "" && m.Settings.MAC != mac {
			return m, errors.New("invalid restore manifest")
		}
		s.key = m.Ticket
		return m, nil
	}
	return m, errors.New("pairing denied, expired or wrong host")
}

// block retries a block that arrives damaged a few times.
func (s *session) block(index int64, hash string, n int) ([]byte, error) {
	for try := 1; ; try++ {
		a, e := s.fetch(fmt.Sprintf("block/?index=%d", index), hash, nil, int64(n))
		if e != nil {
			return nil, e
		}
		expected := a.header.Get("X-Block-SHA256")
		if a.code == 204 && hash != "" && expected == hash {
			return nil, nil
		}
		if a.code != 200 {
			return nil, fmt.Errorf("block %d refused (%d)", index, a.code)
		}
		if len(a.body) == n && checksum(a.body) == expected {
			return a.body, nil
		}
		if try == 3 {
			return nil, fmt.Errorf("invalid block %d", index)
		}
	}
}

func (s *session) run(m manifest, st *stats) error {
	opt := &m.Settings
	fmt.Printf("ULRMM Recovery   %s   %d bytes   %s   %d-byte sectors\n", m.ID, m.Size, m.Firmware, m.Sector)
	for _, p := range m.Partitions {
		fmt.Printf("  %q   %d bytes at %d\n", p.Name, p.Size, p.Offset)
	}
	if !opt.Unattended {
		input := bufio.NewScanner(os.Stdin)
		if opt.Device == "" {
			fmt.Print("Offline target device > ")
			if !input.Scan() {
				return errors.New("no selection")
			}
			opt.Device = strings.TrimSpace(input.Text())
		}
		fmt.Printf("All selected target data will be replaced. Type RESTORE %s > ", opt.Device)
		if !input.Scan() || input.Text() != "RESTORE "+opt.Device {
			return errors.New("restore cancelled")
		}
	}
	d, size, sector, e := openDevice(opt.Device)
	if e != nil {
		return e
	}
	e = restoreDisk(d, size, sector, m, s.block, st)
	e = errors.Join(e, d.Close())
	if e != nil {
		return e
	}
	if opt.Universal {
		return s.universal(m)
	}
	return nil
}

func execute(cfg config) error {
	s, e := pinned(cfg)
	if e != nil {
		return e
	}
	defer s.client.CloseIdleConnections()
	m, e := s.open(cfg.Session)
	if e != nil {
		return e
	}
	var report stats
	start := time.Now()
	e = s.run(m, &report)
	report.Duration = time.Since(start).Milliseconds()
	report.OK = e == nil
	data, _ := json.Marshal(report)
	fmt.Println(string(data))
	r, err := s.fetch("complete/", "", data, 4096)
	if err == nil && r.code != 204 {
		err = fmt.Errorf("report refused (%d)", r.code)
	}
	return errors.Join(e, err)
}
func main() {
	path := flag.String("config", "config.json", "pairing file")
	flag.Parse()
	raw, e := os.ReadFile(*path)
	var cfg config
	if e == nil {
		e = json.Unmarshal(raw, &cfg)
	}
	clear(raw)
	if e == nil {
		e = execute(cfg)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
