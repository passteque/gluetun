package settings

import (
	"github.com/qdm12/gosettings"
	"github.com/qdm12/gosettings/reader"
	"github.com/qdm12/gotree"
)

type BoringPoll struct {
	GluetunCom *bool
	GluetunOrg *bool
}

func (b BoringPoll) validate() error {
	return nil
}

func (b BoringPoll) Copy() BoringPoll {
	return BoringPoll{
		GluetunCom: gosettings.CopyPointer(b.GluetunCom),
		GluetunOrg: gosettings.CopyPointer(b.GluetunOrg),
	}
}

func (b *BoringPoll) overrideWith(other BoringPoll) {
	b.GluetunCom = gosettings.OverrideWithPointer(b.GluetunCom, other.GluetunCom)
	b.GluetunOrg = gosettings.OverrideWithPointer(b.GluetunOrg, other.GluetunOrg)
}

func (b *BoringPoll) setDefaults() {
	b.GluetunCom = gosettings.DefaultPointer(b.GluetunCom, false)
	b.GluetunOrg = gosettings.DefaultPointer(b.GluetunOrg, false)
}

func (b BoringPoll) String() string {
	return b.toLinesNode().String()
}

func (b BoringPoll) toLinesNode() *gotree.Node {
	if !*b.GluetunCom && !*b.GluetunOrg {
		return nil
	}

	node := gotree.New("Boring-poll settings:")
	if *b.GluetunCom && !*b.GluetunOrg {
		node.Append("gluetun.org: on (from gluetun.com, now it's gluetun.org)")
	}
	node.Append("gluetun.org: on")
	return node
}

func (b *BoringPoll) read(r *reader.Reader) (err error) {
	targetToKey := map[**bool]string{
		&b.GluetunCom: "BORINGPOLL_GLUETUNCOM",
		&b.GluetunOrg: "BORINGPOLL_GLUETUNORG",
	}
	for target, key := range targetToKey {
		*target, err = r.BoolPtr(key)
		if err != nil {
			return err
		}
	}
	return nil
}
