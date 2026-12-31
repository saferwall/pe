// Copyright 2021 Saferwall. All rights reserved.
// Use of this source code is governed by Apache v2 license
// license that can be found in the LICENSE file.

package pe

import (
	"reflect"
	"strconv"
	"testing"
)

type TestExceptionEntry struct {
	entryCount  int
	entryIndex  int
	runtimeFunc ImageRuntimeFunctionEntry
	unwindInfo  UnwindInfo
}

func TestParseExceptionDirectory(t *testing.T) {

	tests := []struct {
		in  string
		out TestExceptionEntry
	}{
		{
			getAbsoluteFilePath("test/kernel32.dll"),
			TestExceptionEntry{
				entryCount: 1835,
				entryIndex: 0,
				runtimeFunc: ImageRuntimeFunctionEntry{
					BeginAddress:      0x1010,
					EndAddress:        0x1053,
					UnwindInfoAddress: 0x938b8,
				},
				unwindInfo: UnwindInfo{
					Version:       0x1,
					Flags:         0x0,
					SizeOfProlog:  0x7,
					CountOfCodes:  0x1,
					FrameRegister: 0x0,
					FrameOffset:   0x0,
					UnwindCodes: []UnwindCode{
						{
							CodeOffset:  0x07,
							UnwindOp:    0x2,
							OpInfo:      0x8,
							Operand:     "Size=72",
							FrameOffset: 0x0,
						},
					},
				},
			},
		},
		{
			// function that establishes RBP as frame pointer (FrameRegister=5,
			// FrameOffset=4, i.e. RBP = RSP + 0x40).
			getAbsoluteFilePath("test/putty.exe"),
			TestExceptionEntry{
				entryCount: 1889,
				entryIndex: 1797,
				runtimeFunc: ImageRuntimeFunctionEntry{
					BeginAddress:      0x98430,
					EndAddress:        0x98997,
					UnwindInfoAddress: 0xc9d90,
				},
				unwindInfo: UnwindInfo{
					Version:       0x1,
					Flags:         0x3,
					SizeOfProlog:  0x27,
					CountOfCodes:  0xb,
					FrameRegister: 0x5,
					FrameOffset:   0x4,
					UnwindCodes: []UnwindCode{
						{CodeOffset: 0x19, UnwindOp: 0x4, OpInfo: 0x3, Operand: "Register=RBX, Offset=184", FrameOffset: 0xb8},
						{CodeOffset: 0x15, UnwindOp: 0x3, OpInfo: 0x4, Operand: "Register=RSP"},
						{CodeOffset: 0x10, UnwindOp: 0x2, OpInfo: 0xd, Operand: "Size=112"},
						{CodeOffset: 0xc, UnwindOp: 0x0, OpInfo: 0xf, Operand: "Register=R15"},
						{CodeOffset: 0xa, UnwindOp: 0x0, OpInfo: 0xe, Operand: "Register=R14"},
						{CodeOffset: 0x8, UnwindOp: 0x0, OpInfo: 0xd, Operand: "Register=R13"},
						{CodeOffset: 0x6, UnwindOp: 0x0, OpInfo: 0xc, Operand: "Register=R12"},
						{CodeOffset: 0x4, UnwindOp: 0x0, OpInfo: 0x7, Operand: "Register=RDI"},
						{CodeOffset: 0x3, UnwindOp: 0x0, OpInfo: 0x6, Operand: "Register=RSI"},
						{CodeOffset: 0x2, UnwindOp: 0x0, OpInfo: 0x5, Operand: "Register=RBP"},
					},
					ExceptionHandler: 0x923f8,
				},
			},
		},
		{
			// fake exception directory
			getAbsoluteFilePath("test/0585495341e0ffaae1734acb78708ff55cd3612d844672d37226ef63d12652d0"),
			TestExceptionEntry{
				entryCount: 3349,
				entryIndex: 0,
				runtimeFunc: ImageRuntimeFunctionEntry{
					BeginAddress:      0xf860617,
					EndAddress:        0x205fef60,
					UnwindInfoAddress: 0x2c0365b4,
				},
				unwindInfo: UnwindInfo{},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			ops := Options{Fast: true}
			file, err := New(tt.in, &ops)
			if err != nil {
				t.Fatalf("New(%s) failed, reason: %v", tt.in, err)
			}

			err = file.Parse()
			if err != nil {
				t.Fatalf("Parse(%s) failed, reason: %v", tt.in, err)
			}

			var va, size uint32
			switch file.Is64 {
			case true:
				oh64 := file.NtHeader.OptionalHeader.(ImageOptionalHeader64)
				dirEntry := oh64.DataDirectory[ImageDirectoryEntryException]
				va = dirEntry.VirtualAddress
				size = dirEntry.Size
			case false:
				oh32 := file.NtHeader.OptionalHeader.(ImageOptionalHeader32)
				dirEntry := oh32.DataDirectory[ImageDirectoryEntryException]
				va = dirEntry.VirtualAddress
				size = dirEntry.Size
			}

			err = file.parseExceptionDirectory(va, size)
			if err != nil {
				t.Fatalf("parseExceptionDirectory(%s) failed, reason: %v", tt.in, err)
			}
			got := file.Exceptions
			if len(got) != tt.out.entryCount {
				t.Errorf("Exception entry count assertion failed, got %v, want %v", len(got), tt.out.entryCount)
			}

			runtimeFunc := file.Exceptions[tt.out.entryIndex].RuntimeFunction
			if runtimeFunc != tt.out.runtimeFunc {
				t.Errorf("RuntimeFunction assertion failed, got %v, want %v", len(got), tt.out.entryCount)
			}

			unwindInfo := file.Exceptions[tt.out.entryIndex].UnwindInfo
			if !reflect.DeepEqual(unwindInfo, tt.out.unwindInfo) {
				t.Errorf("UnwindInfo assertion failed, got %v, want %v", unwindInfo, tt.out.unwindInfo)
			}

		})
	}
}

func TestExceptionDirectoryUnwindOpcode(t *testing.T) {

	tests := []struct {
		in  UnwindOpType
		out string
	}{
		{
			UwOpPushNonVol,
			"UWOP_PUSH_NONVOL",
		},
		{
			UnwindOpType(0xff),
			"?",
		},
	}

	for _, tt := range tests {
		name := "CaseUnwindOpcodeEqualTo_" + strconv.Itoa(int(tt.in))
		t.Run(name, func(t *testing.T) {
			got := tt.in.String()
			if got != tt.out {
				t.Errorf("unwind opcode string interpretation, got %v, want %v",
					got, tt.out)
			}
		})
	}
}
