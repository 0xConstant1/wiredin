package layout

import "strings"

// _dictSizes and _dictLimits are how many slots a CoreFoundation dictionary has, and how many
// keys it takes before it grows to the next size (CFBasicHash.c).
var (
	_dictSizes  = [...]int{3, 7, 13, 23, 41, 71, 127, 191, 251, 383, 631}
	_dictLimits = [...]int{3, 6, 11, 19, 32, 52, 85, 118, 155, 237, 390}
)

// hashOrder puts run in the order a CoreFoundation dictionary lists it, its keys the names
// without regard to case, set in run's order. Fields of one name stay together, in order. A run
// larger than any size known stays as it is.
func hashOrder(run []field) {
	size := 0
	for i, limit := range _dictLimits {
		if distinct(run) <= limit {
			size = _dictSizes[i]
			break
		}
	}
	if size == 0 || len(run) < 2 {
		return
	}
	var small [41][]field
	slots := small[:0]
	if size > len(small) {
		slots = make([][]field, 0, size)
	}
	slots = slots[:size]
	for _, f := range run {
		// A key whose slot is taken goes to the next free one.
		at := int(nameHash(f.Name) % uint64(size))
		for len(slots[at]) > 0 && !strings.EqualFold(slots[at][0].Name, f.Name) {
			at = (at + 1) % size
		}
		slots[at] = append(slots[at], f)
	}
	n := 0
	for _, fs := range slots {
		n += copy(run[n:], fs)
	}
}

func distinct(run []field) int {
	n := 0
	for i, f := range run {
		if !has(run[:i], f.Name) {
			n++
		}
	}
	return n
}

// nameHash is CFString's hash of name in lowercase, for the names of up to 96 octets it reads
// whole.
func nameHash(name string) uint64 {
	h := uint64(len(name))
	at := func(i int) uint64 {
		c := name[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		return uint64(c)
	}
	i := 0
	for ; i+4 <= len(name); i += 4 {
		h = h*67503105 + at(i)*16974593 + at(i+1)*66049 + at(i+2)*257 + at(i+3)
	}
	for ; i < len(name); i++ {
		h = h*257 + at(i)
	}
	return h + h<<(len(name)&31)
}
