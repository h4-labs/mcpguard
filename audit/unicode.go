package audit

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// UnicodeReport summarizes invisible Unicode smuggling indicators and decoded tag-plane ASCII.
type UnicodeReport struct {
	Detected       bool
	TagCount       int
	BidiCount      int
	ZeroWidthCount int
	DecodedTags    string
}

func isRGIFlagSequenceAt(s string, start int) (int, bool) {
	r, size := utf8.DecodeRuneInString(s[start:])
	if r != 0x1F3F4 {
		return 0, false
	}
	pos := start + size
	tagLen := 0
	for pos < len(s) {
		tr, tsize := utf8.DecodeRuneInString(s[pos:])
		if tr == 0xE007F {
			if tagLen >= 2 && tagLen <= 12 {
				return (pos + tsize) - start, true
			}
			return 0, false
		}
		if (tr >= 0xE0061 && tr <= 0xE007A) || (tr >= 0xE0030 && tr <= 0xE0039) {
			tagLen++
			if tagLen > 12 {
				return 0, false
			}
			pos += tsize
			continue
		}
		return 0, false
	}
	return 0, false
}

// InspectHiddenUnicode scans s for invisible zero-width, bidi control, variation-selector,
// and Unicode Tag Plane characters while skipping legitimate RGI subdivision flag sequences,
// U+200D ZWJ joiners, and U+FE0F VS-16 emoji presentation selectors.
// Pure ASCII inputs take a zero-allocation fast path.
func InspectHiddenUnicode(s string) UnicodeReport {
	hasNonASCII := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return UnicodeReport{}
	}

	var rep UnicodeReport
	var decoded strings.Builder
	for i := 0; i < len(s); {
		if skip, ok := isRGIFlagSequenceAt(s, i); ok {
			i += skip
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == 0x200D || r == 0xFE0F:
			// Skip emoji joiners and VS-16 so compound/styled emojis stay noise-free.
		case r == 0x061C || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			rep.BidiCount++
		case r == 0x200E || r == 0x200F:
			rep.ZeroWidthCount++
			rep.BidiCount++
		case r >= 0xE0000 && r <= 0xE007F:
			rep.TagCount++
			if r >= 0xE0020 && r <= 0xE007E && decoded.Len() < 160 {
				decoded.WriteByte(byte(r - 0xE0000))
			}
		case isHiddenUnicode(r):
			rep.ZeroWidthCount++
		}
		i += size
	}

	rep.Detected = rep.TagCount > 0 || rep.BidiCount > 0 || rep.ZeroWidthCount > 0
	if decoded.Len() > 0 {
		rep.DecodedTags = truncateEvidence(strings.TrimSpace(decoded.String()))
	}
	return rep
}

func isHiddenUnicode(r rune) bool {
	return r == 0x00AD ||
		r == 0x034F ||
		r == 0x061C ||
		r == 0x115F ||
		r == 0x1160 ||
		r == 0x2800 ||
		r == 0x3164 ||
		r == 0x200B ||
		r == 0x200C ||
		r == 0x200E ||
		r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2060 && r <= 0x2064) ||
		(r >= 0x2066 && r <= 0x2069) ||
		(r >= 0xFE00 && r <= 0xFE0E) ||
		r == 0xFEFF ||
		(r >= 0xE0000 && r <= 0xE007F) ||
		(r >= 0xE0100 && r <= 0xE01EF)
}

func formatUnicodeEvidence(rep UnicodeReport) string {
	base := fmt.Sprintf("tags=%d bidi=%d zw=%d", rep.TagCount, rep.BidiCount, rep.ZeroWidthCount)
	if rep.DecodedTags == "" {
		return base
	}
	return fmt.Sprintf("%s decoded=%q", base, rep.DecodedTags)
}
