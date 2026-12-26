//go:build linux

package nftables

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
)

const (
	protocolNumberIPv4 = 2
	protocolNumberIPv6 = 10
)

const (
	protocolTCP = 6
	protocolUDP = 17
)

// Offsets and length of the source and destination port fields within the
// TCP/UDP transport header, in bytes.
const (
	srcPortOffset = 0
	dstPortOffset = 2
	portLen       = 2
)

// parseProtocol converts a protocol name to its IANA protocol number.
func parseProtocol(protocol string) (uint8, error) {
	switch protocol {
	case "tcp", "tcp-client":
		return protocolTCP, nil
	case "udp":
		return protocolUDP, nil
	default:
		return 0, fmt.Errorf("unsupported protocol: %s", protocol)
	}
}

// nfprotoGuardExprs returns expressions matching the family of the packet, as
// the nft CLI does when matching ip or ipv6 fields in an inet family chain.
func nfprotoGuardExprs(isIPv4 bool) []expr.Any {
	protocolNumber := uint8(protocolNumberIPv6)
	if isIPv4 {
		protocolNumber = protocolNumberIPv4
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocolNumber}},
	}
}

// protocolExprs returns expressions matching the L4 protocol number, as the
// nft CLI does when matching a tcp or udp keyword in an inet family chain.
func protocolExprs(protocol uint8) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
	}
}

// sourceIPExprs returns expressions matching the source IP address of a
// packet, guarded by the address family.
func sourceIPExprs(addr netip.Addr) []expr.Any {
	const ipv4Offset, ipv6Offset = 12, 8
	const ipv4Len, ipv6Len = 4, 16
	offset, length := uint32(ipv6Offset), uint32(ipv6Len)
	if addr.Is4() {
		offset, length = uint32(ipv4Offset), uint32(ipv4Len)
	}
	return append(nfprotoGuardExprs(addr.Is4()),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr.AsSlice()},
	)
}

// destinationIPExprs returns expressions matching the destination IP address
// of a packet, guarded by the address family.
func destinationIPExprs(addr netip.Addr) []expr.Any {
	const ipv4Offset, ipv6Offset = 16, 24
	const ipv4Len, ipv6Len = 4, 16
	offset, length := uint32(ipv6Offset), uint32(ipv6Len)
	if addr.Is4() {
		offset, length = uint32(ipv4Offset), uint32(ipv4Len)
	}
	return append(nfprotoGuardExprs(addr.Is4()),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: addr.AsSlice()},
	)
}

// destinationNotInSubnetsExprs returns expressions matching packets whose
// destination IP address is outside of all the given subnets, guarded by the
// address family of the subnets, which must all be of the same family.
// Expressions of a rule are evaluated in sequence and all must match, so each
// subnet adds a negated comparison against its network address.
func destinationNotInSubnetsExprs(subnets []netip.Prefix) []expr.Any {
	const ipv4Offset, ipv6Offset = 16, 24
	const ipv4Len, ipv6Len = 4, 16
	if len(subnets) == 0 {
		return nil
	}

	isIPv4 := subnets[0].Addr().Is4()
	offset, length := uint32(ipv6Offset), uint32(ipv6Len)
	if isIPv4 {
		offset, length = uint32(ipv4Offset), uint32(ipv4Len)
	}

	exprs := nfprotoGuardExprs(isIPv4)
	for _, subnet := range subnets {
		networkAddr := subnet.Masked().Addr().AsSlice()
		exprs = append(exprs,
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            length,
				Mask:           cidrMask(subnet.Bits(), int(length)),
				Xor:            make([]byte, length),
			},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: networkAddr},
		)
	}

	return exprs
}

// ctStateExprs returns expressions matching any of the given conntrack state
// bits, such as expr.CtStateBitNew. The conntrack state is loaded into the
// register 1, masked with the state bits, and compared against zero, so any
// matching bit makes the expressions match.
func ctStateExprs(states uint32) []expr.Any {
	const stateLen = 4
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            stateLen,
			Mask:           binaryutil.NativeEndian.PutUint32(states),
			Xor:            binaryutil.NativeEndian.PutUint32(0),
		},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, stateLen)},
	}
}

// connmarkExprs returns expressions matching the mark of the connection the
// packet belongs to, equal to the given mark when equal is true and different
// otherwise. Packets which are not tracked, and tracked packets without a mark,
// have a zero mark.
func connmarkExprs(mark uint32, equal bool) []expr.Any {
	cmpOp := expr.CmpOpNeq
	if equal {
		cmpOp = expr.CmpOpEq
	}

	return []expr.Any{
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1},
		&expr.Cmp{Op: cmpOp, Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
	}
}

// connmarkSetExprs returns expressions setting the mark of the connection the
// packet belongs to. The mark is loaded into the register 1 by an immediate
// expression, and the conntrack expression writes it back: setting the source
// register flag makes the library send NFTA_CT_SREG instead of NFTA_CT_DREG,
// which selects the write operations of the kernel.
func connmarkSetExprs(mark uint32) []expr.Any {
	return []expr.Any{
		&expr.Immediate{Register: 1, Data: binaryutil.NativeEndian.PutUint32(mark)},
		&expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true},
	}
}

// destinationSubnetExprs returns expressions matching the destination IP
// address within the given subnet, guarded by the address family.
func destinationSubnetExprs(subnet netip.Prefix) []expr.Any {
	const ipv4Offset, ipv6Offset = 16, 24
	const ipv4Len, ipv6Len = 4, 16
	offset, length := ipv6Offset, ipv6Len
	if subnet.Addr().Is4() {
		offset, length = ipv4Offset, ipv4Len
	}
	mask := cidrMask(subnet.Bits(), length)
	networkAddr := subnet.Masked().Addr().AsSlice()
	return append(nfprotoGuardExprs(subnet.Addr().Is4()),
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: uint32(offset), Len: uint32(length)},
		&expr.Bitwise{
			SourceRegister: 1,
			DestRegister:   1,
			Len:            uint32(length),
			Mask:           mask,
			Xor:            make([]byte, length),
		},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: networkAddr},
	)
}

// sourcePortExprs returns expressions matching the source port of a TCP or
// UDP packet.
func sourcePortExprs(port uint16) []expr.Any {
	portData := make([]byte, portLen)
	binary.BigEndian.PutUint16(portData, port)
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: srcPortOffset, Len: portLen},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portData},
	}
}

// destinationPortExprs returns expressions matching the destination port of a
// TCP or UDP packet.
func destinationPortExprs(port uint16) []expr.Any {
	portData := make([]byte, portLen)
	binary.BigEndian.PutUint16(portData, port)
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: dstPortOffset, Len: portLen},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: portData},
	}
}

// cidrMask returns the binary mask for a CIDR prefix length.
func cidrMask(bits, addrLen int) []byte {
	const bitsPerByte = 8
	const fullByte = 0xff

	result := make([]byte, addrLen)
	fullBytes := bits / bitsPerByte
	remainingBits := bits % bitsPerByte
	for i := range fullBytes {
		result[i] = fullByte
	}
	if remainingBits > 0 {
		result[fullBytes] = byte((fullByte << (bitsPerByte - remainingBits)) & fullByte)
	}
	return result
}

// inputInterfaceExprs returns expressions matching packets entering the given
// interface, or nil if the interface is empty or "*", in which case all
// interfaces are matched.
func inputInterfaceExprs(intf string) []expr.Any {
	if intf == "" || intf == "*" {
		return nil
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte(intf + "\x00")},
	}
}

// outputInterfaceExprs returns expressions matching packets leaving the given
// interface, or nil if the interface is empty or "*", in which case all
// interfaces are matched.
func outputInterfaceExprs(intf string) []expr.Any {
	if intf == "" || intf == "*" {
		return nil
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte(intf + "\x00")},
	}
}
