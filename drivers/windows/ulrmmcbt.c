// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

// Lab volume filter. Dirty since attach, intentionally never cleared by a reader.
// Paging, discard and missed writes cannot be excluded. Retain the full VSS scan.
#include "ulrmmcbt.h"

NTSTATUS DriverEntry(PDRIVER_OBJECT object, PUNICODE_STRING registry)
{
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, CbtAdd);
    return WdfDriverCreate(object, registry, WDF_NO_OBJECT_ATTRIBUTES,
                           &config, WDF_NO_HANDLE);
}

NTSTATUS CbtAdd(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_OBJECT_ATTRIBUTES attr;
    WDF_IO_QUEUE_CONFIG queue;
    WDFDEVICE device;
    WDFMEMORY memory;
    PVOID buffer;
    CBT_DEVICE *state;
    NTSTATUS status;
    LARGE_INTEGER epoch;
    UNREFERENCED_PARAMETER(driver);

    WdfFdoInitSetFilter(init);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, CBT_DEVICE);
    status = WdfDeviceCreate(&init, &attr, &device);
    if (!NT_SUCCESS(status)) return status;

    state = CbtDevice(device);
    WDF_OBJECT_ATTRIBUTES_INIT(&attr);
    attr.ParentObject = device;
    status = WdfSpinLockCreate(&attr, &state->Lock);
    if (!NT_SUCCESS(status)) return status;
    status = WdfMemoryCreate(&attr, NonPagedPoolNx, 'tbcU', CBT_BYTES, &memory, &buffer);
    if (!NT_SUCCESS(status)) return status;
    RtlZeroMemory(buffer, CBT_BYTES);
    RtlInitializeBitMap(&state->Dirty, (PULONG)buffer, CBT_BLOCKS);
    KeQuerySystemTimePrecise(&epoch);
    state->Header.Version = 1;
    state->Header.Shift = CBT_SHIFT;
    state->Header.Epoch = (ULONGLONG)epoch.QuadPart;
    state->Header.Blocks = CBT_BLOCKS;
    state->Header.Overflow = 0;

    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchParallel);
    queue.PowerManaged = WdfFalse;
    queue.EvtIoWrite = CbtWrite;
    queue.EvtIoDeviceControl = CbtControl;
    return WdfIoQueueCreate(device, &queue, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

static VOID Forward(WDFQUEUE queue, WDFREQUEST request)
{
    WDF_REQUEST_SEND_OPTIONS options;
    WDFIOTARGET target = WdfDeviceGetIoTarget(WdfIoQueueGetDevice(queue));
    WDF_REQUEST_SEND_OPTIONS_INIT(&options, WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET);
    WdfRequestFormatRequestUsingCurrentType(request);
    if (!WdfRequestSend(request, target, &options))
        WdfRequestComplete(request, WdfRequestGetStatus(request));
}

VOID CbtWrite(WDFQUEUE queue, WDFREQUEST request, size_t length)
{
    WDF_REQUEST_PARAMETERS params;
    CBT_DEVICE *state = CbtDevice(WdfIoQueueGetDevice(queue));
    ULONGLONG start, limit = (ULONGLONG)CBT_BLOCKS << CBT_SHIFT;
    WDF_REQUEST_PARAMETERS_INIT(&params);
    WdfRequestGetParameters(request, &params);
    start = (ULONGLONG)params.Parameters.Write.DeviceOffset;
    WdfSpinLockAcquire(state->Lock);
    if (start >= limit || length > limit - start) {
        state->Header.Overflow = 1;
    } else if (length != 0) {
        ULONG first = (ULONG)(start >> CBT_SHIFT);
        ULONG last = (ULONG)((start + length - 1) >> CBT_SHIFT);
        RtlSetBits(&state->Dirty, first, last - first + 1);
    }
    WdfSpinLockRelease(state->Lock);
    Forward(queue, request);
}

VOID CbtControl(WDFQUEUE queue, WDFREQUEST request, size_t outLength,
                size_t inLength, ULONG control)
{
    CBT_DEVICE *state = CbtDevice(WdfIoQueueGetDevice(queue));
    CBT_REQUEST *input, page;
    PVOID output;
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    size_t written = 0;
    if (control != CBT_QUERY && control != CBT_READ) {
        Forward(queue, request);
        return;
    }
    if (control == CBT_QUERY && inLength == 0 && outLength == sizeof(CBT_HEADER)) {
        status = WdfRequestRetrieveOutputBuffer(request, sizeof(CBT_HEADER), &output, NULL);
        if (NT_SUCCESS(status)) {
            WdfSpinLockAcquire(state->Lock);
            RtlCopyMemory(output, &state->Header, sizeof(CBT_HEADER));
            WdfSpinLockRelease(state->Lock);
            written = sizeof(CBT_HEADER);
        }
    } else if (control == CBT_READ && inLength == sizeof(CBT_REQUEST) &&
               outLength > 0 && outLength <= 4096 &&
               NT_SUCCESS(WdfRequestRetrieveInputBuffer(request, sizeof(CBT_REQUEST),
                                                        (PVOID *)&input, NULL))) {
        // METHOD_BUFFERED shares a buffer, so copy the request before writing.
        page = *input;
        if (page.Epoch == state->Header.Epoch && page.Length == outLength &&
            page.Offset <= CBT_BYTES - page.Length) {
            status = WdfRequestRetrieveOutputBuffer(request, outLength, &output, NULL);
            if (NT_SUCCESS(status)) {
                WdfSpinLockAcquire(state->Lock);
                RtlCopyMemory(output, (PUCHAR)state->Dirty.Buffer + page.Offset, outLength);
                WdfSpinLockRelease(state->Lock);
                written = outLength;
            }
        }
    }
    WdfRequestCompleteWithInformation(request, status, written);
}
