// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

#pragma once
#include <ntddk.h>
#include <wdf.h>

#define CBT_QUERY CTL_CODE(0x8001, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
#define CBT_READ  CTL_CODE(0x8001, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define CBT_SHIFT 20
#define CBT_BLOCKS (1UL << 24)
#define CBT_BYTES (CBT_BLOCKS / 8)

typedef struct {
    ULONG Version, Shift;
    ULONGLONG Epoch;
    ULONG Blocks, Overflow;
} CBT_HEADER;
typedef struct {
    ULONGLONG Epoch;
    ULONG Offset, Length;
} CBT_REQUEST;
C_ASSERT(sizeof(CBT_HEADER) == 24);
C_ASSERT(sizeof(CBT_REQUEST) == 16);
C_ASSERT(CBT_QUERY == 0x80016000);
C_ASSERT(CBT_READ == 0x80016004);

typedef struct {
    WDFSPINLOCK Lock;
    CBT_HEADER Header;
    RTL_BITMAP Dirty;
} CBT_DEVICE;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(CBT_DEVICE, CbtDevice)

DRIVER_INITIALIZE DriverEntry;
EVT_WDF_DRIVER_DEVICE_ADD CbtAdd;
EVT_WDF_IO_QUEUE_IO_WRITE CbtWrite;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL CbtControl;
