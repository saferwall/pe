// Copyright 2018 Saferwall. All rights reserved.
// Use of this source code is governed by Apache v2 license
// license that can be found in the LICENSE file.

package pe

import (
	"reflect"
	"testing"
)

type TestRsrcDir struct {
	Level1ImgRsrcDir   ImageResourceDirectory
	Level2Index        int
	Level2ImgRsrcDir   ImageResourceDirectory
	Level3Index        int
	Level3ImgRsrcDir   ImageResourceDirectory
	Level3RsrcDirEntry ResourceDirectoryEntry
	Level4Index        int
	Level4RsrcDirEntry ResourceDirectoryEntry
}

func TestParseResourceDirectory(t *testing.T) {

	tests := []struct {
		in  string
		out TestRsrcDir
	}{
		{
			getAbsoluteFilePath("test/putty.exe"),
			TestRsrcDir{
				Level1ImgRsrcDir: ImageResourceDirectory{
					Characteristics:      0x0,
					TimeDateStamp:        0x0,
					MajorVersion:         0x0,
					MinorVersion:         0x0,
					NumberOfNamedEntries: 0x0,
					NumberOfIDEntries:    0x6,
				},
				Level2Index: 0x3,
				Level2ImgRsrcDir: ImageResourceDirectory{
					Characteristics:      0x0,
					TimeDateStamp:        0x0,
					MajorVersion:         0x0,
					MinorVersion:         0x0,
					NumberOfNamedEntries: 0x0,
					NumberOfIDEntries:    0x1,
				},
				Level3Index: 0x0,
				Level3ImgRsrcDir: ImageResourceDirectory{
					Characteristics:      0x0,
					TimeDateStamp:        0x0,
					MajorVersion:         0x0,
					MinorVersion:         0x0,
					NumberOfNamedEntries: 0x0,
					NumberOfIDEntries:    0x1,
				},
				Level4Index: 0x0,
				Level4RsrcDirEntry: ResourceDirectoryEntry{
					Struct: ImageResourceDirectoryEntry{
						Name:         0x409,
						OffsetToData: 0x460,
					},
					Name:          "",
					ID:            0x409,
					IsResourceDir: false,
					Data: ResourceDataEntry{
						Lang:    0x9,
						SubLang: 0x1,
						Struct: ImageResourceDataEntry{
							OffsetToData: 0x124838,
							Size:         0x324,
							CodePage:     0x0,
							Reserved:     0x0,
						},
					},
				},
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
			if file.Is64 {
				oh64 := file.NtHeader.OptionalHeader.(ImageOptionalHeader64)
				dirEntry := oh64.DataDirectory[ImageDirectoryEntryResource]
				va = dirEntry.VirtualAddress
				size = dirEntry.Size
			} else {
				oh32 := file.NtHeader.OptionalHeader.(ImageOptionalHeader32)
				dirEntry := oh32.DataDirectory[ImageDirectoryEntryResource]
				va = dirEntry.VirtualAddress
				size = dirEntry.Size
			}

			err = file.parseResourceDirectory(va, size)
			if err != nil {
				t.Fatalf("parseResourceDirectory(%s) failed, reason: %v", tt.in, err)
			}

			rsrc := file.Resources
			if rsrc.Struct != tt.out.Level1ImgRsrcDir {
				t.Fatalf("level 1 resource directory assertion failed, got %v, want %v",
					rsrc.Struct, tt.out.Level1ImgRsrcDir)
			}

			rsrcDirLevel2 := rsrc.Entries[tt.out.Level2Index].Directory
			if rsrcDirLevel2.Struct != tt.out.Level2ImgRsrcDir {
				t.Fatalf("level 2 resource directory assertion failed, got %v, want %v",
					rsrc.Struct, tt.out.Level2ImgRsrcDir)
			}

			rsrcDirLevel3 := rsrcDirLevel2.Entries[tt.out.Level3Index].Directory
			if rsrcDirLevel3.Struct != tt.out.Level3ImgRsrcDir {
				t.Fatalf("level 3 resource directory assertion failed, got %v, want %v",
					rsrc.Struct, tt.out.Level3ImgRsrcDir)
			}

			rsrcDirEntry := rsrcDirLevel3.Entries[tt.out.Level4Index]
			if !reflect.DeepEqual(rsrcDirEntry, tt.out.Level4RsrcDirEntry) {
				t.Fatalf("level 3 resource directory entry assertion failed, got %v, want %v",
					rsrc.Struct, tt.out.Level3ImgRsrcDir)
			}
		})
	}
}

func TestResourceTypeString(t *testing.T) {

	tests := []struct {
		in  ResourceType
		out string
	}{
		{
			RTCursor,
			"Cursor",
		},
		{
			ResourceType(0xff),
			"?",
		},
	}

	for _, tt := range tests {
		t.Run(tt.out, func(t *testing.T) {

			rsrcTypeString := tt.in.String()
			if rsrcTypeString != tt.out {
				t.Fatalf("resource type string conversion failed, got %v, want %v",
					rsrcTypeString, tt.out)
			}
		})
	}
}

func TestResourceLangString(t *testing.T) {

	tests := []struct {
		in  ResourceLang
		out string
	}{
		{

			LangArabic,
			"Arabic (ar)",
		},
		{
			ResourceLang(0x0004),
			"Chinese (zh)",
		},
		{
			ResourceLang(0xffff),
			"?",
		},
	}

	for _, tt := range tests {
		t.Run(tt.out, func(t *testing.T) {

			rsrcLangString := tt.in.String()
			if rsrcLangString != tt.out {
				t.Fatalf("resource language string conversion failed, got %v, want %v",
					rsrcLangString, tt.out)
			}
		})
	}
}

func TestResourceSubLangString(t *testing.T) {

	tests := []struct {
		in  ResourceSubLang
		out string
	}{
		{

			SubLangArabicMorocco,
			"Arabic Morocco (ar-MA)",
		},
		{
			ResourceSubLang(0xffff),
			"?",
		},
	}

	for _, tt := range tests {
		t.Run(tt.out, func(t *testing.T) {

			rsrcSubLangString := tt.in.String()
			if rsrcSubLangString != tt.out {
				t.Fatalf("resource sub-language string conversion failed, got %v, want %v",
					rsrcSubLangString, tt.out)
			}
		})
	}
}

func TestPrettyResourceLang(t *testing.T) {
	tests := []struct {
		id  uint32
		out string
	}{
		{0x0409, "English United States (en-US)"},
		{0x04FF, "?"},
		{0x0004, "Chinese (Simplified) (zh-Hans)"},
		{0x0404, "Chinese (Traditional) Taiwan (zh-TW)"},
		{0x0804, "Chinese (Simplified) People's Republic Of China (zh-CN)"},
		{0x0C04, "Chinese (Traditional) Hong Kong S.a.r. (zh-HK)"},
		{0x1004, "Chinese (Simplified) Singapore (zh-SG)"},
		{0x1404, "Chinese (Traditional) Macao S.a.r. (zh-MO)"},
		{0x7804, "?"},
		{0x7C04, "Chinese (Traditional) (zh-Hant)"},
		{0x0414, "Norwegian (Bokmal) Norway (nb-NO)"},
		{0x0814, "Norwegian (Nynorsk) Norway (nn-NO)"},
		{0x0803, "Valencian Spain (ca-ESvalencia)"},
		{0x081A, "Serbian (Latin) Serbia And Montenegro (Former) (sr-Latn-CS)"},
		{0x0C1A, "Serbian (Cyrillic) Serbia And Montenegro (Former) (sr-Cyrl-CS)"},
		{0x141A, "Bosnian (Latin) Bosnia And Herzegovina (bs-Latn-BA)"},
		{0x181A, "Serbian (Latin) Bosnia And Herzegovina (sr-Latn-BA)"},
		{0x1C1A, "Serbian (Cyrillic) Bosnia And Herzegovina (sr-Cyrl-BA)"},
		{0x201A, "Bosnian (Cyrillic) Bosnia And Herzegovina (bs-Cyrl-BA)"},
		{0x241A, "Serbian (Latin) Serbia (sr-Latn-RS)"},
		{0x281A, "Serbian (Cyrillic) Serbia (sr-Cyrl-RS)"},
		{0x2C1A, "Serbian (Latin) Montenegro (sr-Latn-ME)"},
		{0x301A, "Serbian (Cyrillic) Montenegro (sr-Cyrl-ME)"},
		{0x641A, "Bosnian (Cyrillic) (bs-Cyrl)"},
		{0x681A, "Bosnian (Latin) (bs-Latn)"},
		{0x6C1A, "Serbian (Cyrillic) (sr-Cyrl)"},
		{0x701A, "Serbian (Latin) (sr-Latn)"},
		{0x082C, "Azerbaijani (Cyrillic) Azerbaijan (az-Cyrl-AZ)"},
		{0x742C, "Azerbaijani (Cyrillic) (az-Cyrl)"},
		{0x082E, "Lower Sorbian Germany (dsb-DE)"},
		{0x103B, "Sami (Lule) Norway (smj-NO)"},
		{0x143B, "Sami (Lule) Sweden (smj-SE)"},
		{0x183B, "Sami (Southern) Norway (sma-NO)"},
		{0x1C3B, "Sami (Southern) Sweden (sma-SE)"},
		{0x203B, "Sami (Skolt) Finland (sms-FI)"},
		{0x243B, "Sami (Inari) Finland (smn-FI)"},
		{0x0843, "Uzbek (Cyrillic) Uzbekistan (uz-Cyrl-UZ)"},
		{0x7843, "Uzbek (Cyrillic) (uz-Cyrl)"},
		{0x0C51, "Dzongkha Bhutan (dz-BT)"},
		{0x0C13, "?"}, // previously Dzongkha under Dutch
		{0x005C, "?"}, // previously Chinese under Cherokee
		{0x084D, "?"}, // previously Azerbaijani under Assamese
		{0x2023, "?"}, // previously Bosnian under Belarusian
		{0x2891, "?"}, // previously Serbian under Scottish Gaelic
		{0x0880, "?"}, // previously Uzbek under Uyghur
	}

	for _, tt := range tests {
		got := PrettyResourceLang(ResourceLang(tt.id&0x3ff), int(tt.id>>10))
		if got != tt.out {
			t.Errorf("LANGID 0x%04x: got %q, want %q", tt.id, got, tt.out)
		}
	}

	// Existing exported full-LCID constant still works when passed directly.
	if got := PrettyResourceLang(LangChineseSimplified, 0x2); got != "Chinese (Simplified) People's Republic Of China (zh-CN)" {
		t.Errorf("LangChineseSimplified/0x2: got %q", got)
	}
}

func TestPrettyResourceLangFromPE(t *testing.T) {
	file, err := New(getAbsoluteFilePath("test/PSCRIPT5.DLL"), &Options{})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if err := file.Parse(); err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	want := map[uint32]string{
		0x0404: "Chinese (Traditional) Taiwan (zh-TW)",
		0x0804: "Chinese (Simplified) People's Republic Of China (zh-CN)",
		0x0414: "Norwegian (Bokmal) Norway (nb-NO)",
	}
	got := make(map[uint32]string)
	for _, typeEntry := range file.Resources.Entries {
		if typeEntry.ID != VersionResourceType {
			continue
		}
		for _, nameEntry := range typeEntry.Directory.Entries {
			for _, langEntry := range nameEntry.Directory.Entries {
				if _, ok := want[langEntry.ID]; ok {
					got[langEntry.ID] = PrettyResourceLang(langEntry.Data.Lang, int(langEntry.Data.SubLang))
				}
			}
		}
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("LANGID 0x%04x: got %q, want %q", id, got[id], w)
		}
	}
}
