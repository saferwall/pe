// Copyright 2018 Saferwall. All rights reserved.
// Use of this source code is governed by Apache v2 license
// license that can be found in the LICENSE file.

package pe

import (
	"encoding/binary"
	"os"
	"reflect"
	"sort"
	"testing"
)

func TestSectionDataOverflow(t *testing.T) {
	data := make([]byte, 1024)
	file, err := NewBytes(data, &Options{})
	if err != nil {
		t.Fatal(err)
	}
	file.Is32 = true
	file.NtHeader.OptionalHeader = ImageOptionalHeader32{FileAlignment: 512, SectionAlignment: 4096}

	tests := []struct {
		name       string
		pointer    uint32
		size       uint32
		start      uint32
		length     uint32
		wantLength int
	}{
		{"wrapped section end", 512, ^uint32(0) - 100, 0, 0, 512},
		{"wrapped requested end", 512, 100, 0, ^uint32(0), 100},
		{"section starts at EOF", 1024, ^uint32(0), 0, 0, 0},
		{"start beyond section", 0, 20, 4096 + 21, 10, 0},
		{"start before virtual address", 0, 20, 4095, 10, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			section := Section{Header: ImageSectionHeader{
				PointerToRawData: tt.pointer,
				SizeOfRawData:    tt.size,
				VirtualAddress:   4096,
			}}
			if got := len(section.Data(tt.start, tt.length, file)); got != tt.wantLength {
				t.Errorf("Data length = %d, want %d", got, tt.wantLength)
			}
		})
	}
}

func TestParseSectionHeaderWithOverflowingRawSize(t *testing.T) {
	data, err := os.ReadFile(getAbsoluteFilePath("test/putty.exe"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := NewBytes(data, &Options{SectionEntropy: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := file.ParseDOSHeader(); err != nil {
		t.Fatal(err)
	}
	if err := file.ParseNTHeader(); err != nil {
		t.Fatal(err)
	}

	sectionOffset := file.DOSHeader.AddressOfNewEXEHeader + 4 +
		uint32(binary.Size(file.NtHeader.FileHeader)) +
		uint32(file.NtHeader.FileHeader.SizeOfOptionalHeader)
	pointer := uint32(len(data))
	alignedPointer := (pointer / 512) * 512
	binary.LittleEndian.PutUint32(data[sectionOffset+16:], ^uint32(0)-alignedPointer+101)
	binary.LittleEndian.PutUint32(data[sectionOffset+20:], pointer)

	if err := file.ParseSectionHeader(); err != nil {
		t.Fatal(err)
	}
	if len(file.Sections) == 0 || file.Sections[0].Entropy == nil {
		t.Fatal("malformed section was not parsed with entropy enabled")
	}
	wantAnomaly := "Section `.text` SizeOfRawData is larger than file"
	for _, anomaly := range file.Anomalies {
		if anomaly == wantAnomaly {
			return
		}
	}
	t.Errorf("missing %q anomaly", wantAnomaly)
}

type TestSection struct {
	sectionCount int
	sectionIndex int
	sectionName  string
	header       ImageSectionHeader
	sectionFlags []string
	entropy      float64
}

func TestParseSectionHeaders(t *testing.T) {

	tests := []struct {
		in  string
		out TestSection
	}{
		{getAbsoluteFilePath("test/putty.exe"),
			TestSection{
				sectionCount: 8,
				sectionIndex: 3,
				sectionName:  ".pdata",
				header: ImageSectionHeader{
					Name:             [8]uint8{0x2e, 0x70, 0x64, 0x61, 0x74, 0x61, 0x0, 0x0},
					VirtualSize:      0x588c,
					VirtualAddress:   0xd2000,
					SizeOfRawData:    0x5a00,
					PointerToRawData: 0xc9c00,
					Characteristics:  0x40000040,
				},
				sectionFlags: []string{"Initialized Data", "Readable"},
				entropy:      5.789589357441211,
			}},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			file, err := New(tt.in, &Options{})
			if err != nil {
				t.Fatalf("New(%s) failed, reason: %v", tt.in, err)
			}
			err = file.Parse()
			if err != nil {
				t.Fatalf("Parse(%s) failed, reason: %v", tt.in, err)
			}

			sections := file.Sections
			if len(sections) != tt.out.sectionCount {
				t.Errorf("sections count assertion failed, got %v, want %v",
					len(sections), tt.out.sectionCount)
			}

			section := sections[tt.out.sectionIndex]
			if !reflect.DeepEqual(section.Header, tt.out.header) {
				t.Errorf("section header assertion failed, got %v, want %v",
					section.Header, tt.out.header)
			}

			sectionName := sections[tt.out.sectionIndex].String()
			if sectionName != tt.out.sectionName {
				t.Errorf("section name assertion failed, got %v, want %v",
					sectionName, tt.out.sectionName)
			}

			prettySectionFlags := section.PrettySectionFlags()
			sort.Strings(prettySectionFlags)
			if !reflect.DeepEqual(prettySectionFlags, tt.out.sectionFlags) {
				t.Errorf("pretty section flags assertion failed, got %v, want %v",
					prettySectionFlags, tt.out.sectionFlags)
			}

			entropy := sections[tt.out.sectionIndex].CalculateEntropy(file)
			if entropy != tt.out.entropy {
				t.Errorf("entropy calculation failed, got %v, want %v",
					entropy, tt.out.entropy)
			}
		})
	}
}
