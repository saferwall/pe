// Copyright 2018 Saferwall. All rights reserved.
// Use of this source code is governed by Apache v2 license
// license that can be found in the LICENSE file.

package pe

import (
	"os"
	"testing"
)

type TestExport struct {
	entryCount int
	entryIndex int
	name       string
	imgExpDir  ImageExportDirectory
	expFunc    ExportFunction
}

func TestExportDirectory(t *testing.T) {

	tests := []struct {
		in  string
		out TestExport
	}{
		{
			getAbsoluteFilePath("test/kernel32.dll"),
			TestExport{
				entryCount: 1633,
				entryIndex: 0,
				name:       "KERNEL32.dll",
				imgExpDir: ImageExportDirectory{
					TimeDateStamp:         0x38B369C4,
					Name:                  0x0009E1D2,
					Base:                  0x1,
					NumberOfFunctions:     0x661,
					NumberOfNames:         0x661,
					AddressOfFunctions:    0x0009A208,
					AddressOfNames:        0x0009BB8C,
					AddressOfNameOrdinals: 0x0009D510,
				},
				expFunc: ExportFunction{
					Ordinal:      0x1,
					FunctionRVA:  0x0009E1F7,
					NameRVA:      0x0009E1DF,
					Name:         "AcquireSRWLockExclusive",
					Forwarder:    "NTDLL.RtlAcquireSRWLockExclusive",
					ForwarderRVA: 0x9CBF7,
				},
			},
		},
		{
			getAbsoluteFilePath("test/mfc140u.dll"),
			TestExport{
				entryCount: 14103,
				entryIndex: 0,
				name:       "KERNEL32.dll",
				imgExpDir: ImageExportDirectory{
					TimeDateStamp:      0x5b8f7bca,
					Name:               0x3e2e0c,
					Base:               0x100,
					NumberOfFunctions:  0x371d,
					AddressOfFunctions: 0x3d5198,
				},
				expFunc: ExportFunction{
					Ordinal:     0x100,
					FunctionRVA: 0x275fa0,
				},
			},
		},
		{
			// Exports 4 functions by name and the rest by ordinal only.
			// AddressOfNames lies near the end of .rdata, so the ordinal-only
			// exports must be bounded by AddressOfFunctions instead.
			getAbsoluteFilePath("test/mfc40u.dll"),
			TestExport{
				entryCount: 5517,
				entryIndex: 4,
				name:       "MFC40u.DLL",
				imgExpDir: ImageExportDirectory{
					TimeDateStamp:         0x31e4712e,
					Name:                  0xc2d08,
					Base:                  0x1,
					NumberOfFunctions:     0x169e,
					NumberOfNames:         0x4,
					AddressOfFunctions:    0xbd278,
					AddressOfNames:        0xc2cf0,
					AddressOfNameOrdinals: 0xc2d00,
				},
				expFunc: ExportFunction{
					Ordinal:     0x100,
					FunctionRVA: 0x48db6,
				},
			},
		},
		// {
		// 	// TODO: ThreadSanitizer failed to allocate 0x000048000000 (1207959552) in Github CI
		// 	getAbsoluteFilePath("test/0b1d3d3664915577ab9a32188d29bbf3542b86c7b9ce333e245496c3018819f1"),
		// 	TestExport{
		// 		entryCount: 7728638,
		// 		entryIndex: 0,
		// 		name:       "",
		// 		imgExpDir: ImageExportDirectory{
		// 			Characteristics:       0xac0000,
		// 			TimeDateStamp:         0xac0000,
		// 			MinorVersion:          0xac,
		// 			Name:                  0xac0000,
		// 			Base:                  0xac0000,
		// 			NumberOfFunctions:     0xac0000,
		// 			NumberOfNames:         0xac0000,
		// 			AddressOfFunctions:    0xac0000,
		// 			AddressOfNames:        0xac0000,
		// 			AddressOfNameOrdinals: 0xac0000,
		// 		},
		// 		expFunc: ExportFunction{
		// 			Ordinal:     0xac0000,
		// 			FunctionRVA: 0xac0000,
		// 			NameRVA:     0xac0000,
		// 		},
		// 	},
		// },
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

			if file.Is64 {
				oh64 := file.NtHeader.OptionalHeader.(ImageOptionalHeader64)
				dirEntry := oh64.DataDirectory[ImageDirectoryEntryExport]
				va = dirEntry.VirtualAddress
				size = dirEntry.Size
			} else {
				oh32 := file.NtHeader.OptionalHeader.(ImageOptionalHeader32)
				dirEntry := oh32.DataDirectory[ImageDirectoryEntryExport]
				va = dirEntry.VirtualAddress
				size = dirEntry.Size
			}

			err = file.parseExportDirectory(va, size)
			if err != nil {
				t.Fatalf("parseExportDirectory(%s) failed, reason: %v", tt.in, err)
			}

			export := file.Export
			if len(export.Functions) != tt.out.entryCount {
				t.Fatalf("export functions count assertion failed, got %v, want %v",
					len(export.Functions), tt.out.entryCount)
			}

			imgExpDir := export.Struct
			if imgExpDir != tt.out.imgExpDir {
				t.Fatalf("image export directory assertion failed, got %v, want %v",
					imgExpDir, tt.out.imgExpDir)
			}

			if len(export.Functions) > 0 {
				expFunc := export.Functions[tt.out.entryIndex]
				if expFunc != tt.out.expFunc {
					t.Fatalf("export entry assertion failed, got %v, want %v", expFunc, tt.out.expFunc)
				}
			}
		})
	}
}

func TestExportDirectoryNameCharset(t *testing.T) {
	in := getAbsoluteFilePath("test/jobexec.dll")
	data, err := os.ReadFile(in)
	if err != nil {
		t.Fatalf("ReadFile(%s) failed, reason: %v", in, err)
	}
	file, err := NewBytes(data, &Options{})
	if err != nil {
		t.Fatalf("NewBytes(%s) failed, reason: %v", in, err)
	}
	if err = file.Parse(); err != nil {
		t.Fatalf("Parse(%s) failed, reason: %v", in, err)
	}
	nameOffset := file.GetOffsetFromRva(file.Export.Functions[1].NameRVA)

	tests := []struct {
		char  byte
		named int
	}{
		// gcc exports names such as __emutls_v._ZSt11__once_call.
		{'.', 4},
		{0x01, 1},
	}

	for _, tt := range tests {
		patched := append([]byte(nil), data...)
		patched[nameOffset+1] = tt.char
		file, err := NewBytes(patched, &Options{})
		if err != nil {
			t.Fatalf("NewBytes(%s) failed, reason: %v", in, err)
		}
		if err = file.Parse(); err != nil {
			t.Fatalf("Parse(%s) failed, reason: %v", in, err)
		}
		named := 0
		for _, fn := range file.Export.Functions {
			if fn.Name != "" {
				named++
			}
		}
		if named != tt.named {
			t.Errorf("named exports with %q in a name got %d, want %d",
				tt.char, named, tt.named)
		}
	}
}
