package device

import (
	"encoding/binary"
	"os"
	"sync/atomic"
)

// peerDaita is the padding's state on a peer, embedded in Peer as one line of the patch.
type peerDaita struct {
	daita           atomic.Pointer[Daita]
	outboundPackets atomic.Int32
	replacedPackets atomic.Int32
	// Wire bytes of dummy packets, inside txBytes and rxBytes; NetBird subtracts them to count real traffic.
	paddingTx atomic.Uint64
	paddingRx atomic.Uint64
	// Dummy bytes in the batch RoutineSequentialReceiver is counting; only that goroutine touches it.
	rxPending uint64
}

// elemDaita is the padding's state on a queued packet, embedded in QueueOutboundElement; clearPointers zeroes it.
type elemDaita struct {
	countedFor *Peer // set while the packet counts in countedFor's replaceable packets
	dummy      bool  // a dummy packet, whose wire bytes go to the peer's paddingTx once sent
}

// The hooks in WireGuard's packet path: one call each, nothing when padding is off.

func (peer *Peer) daitaEvent(e EventType) {
	if d := peer.getDaita(); d != nil {
		d.Event(peer, e, 0)
	}
}

// daitaReceived: n packets arrived from the tunnel for this peer.
func (peer *Peer) daitaReceived(n int) {
	if d := peer.getDaita(); d != nil {
		for range n {
			d.Event(peer, TunnelReceived, 0)
		}
	}
}

// daitaDummyReceived reports a decrypted dummy, to be dropped; its bytes wait for daitaRxCounted.
func (peer *Peer) daitaDummyReceived(packet []byte) bool {
	if packet[0] != DaitaPaddingMarker {
		return false
	}
	peer.rxPending += uint64(len(packet) + MinMessageSize)
	if d := peer.getDaita(); d != nil && len(packet) >= int(DaitaHeaderLen) &&
		int(binary.BigEndian.Uint16(packet[DaitaOffsetTotalLength:DaitaOffsetTotalLength+2])) <= len(packet) {
		d.Event(peer, PaddingReceived, 0)
	}
	return true
}

// daitaRxCounted runs after the batch's rxBytes are added: a reader that loads paddingRx first then never sees dummies
// the total does not hold yet.
func (peer *Peer) daitaRxCounted() {
	peer.paddingRx.Add(peer.rxPending)
	peer.rxPending = 0
}

// daitaSending counts the real packets about to be staged and records their sizes; it returns how many there are.
func (peer *Peer) daitaSending(elems []*QueueOutboundElement) int {
	if d := peer.getDaita(); d != nil {
		for _, elem := range elems {
			peer.countOutbound(elem)
			d.RecordSize(len(elem.packet))
		}
	}
	return len(elems)
}

// daitaSent: n real packets were handed to the sender.
func (peer *Peer) daitaSent(n int) {
	if d := peer.getDaita(); d != nil {
		for range n {
			d.Event(peer, NormalSent, 0)
		}
	}
}

// daitaTunnelSent: a batch left on the wire, or failed with err.
func (peer *Peer) daitaTunnelSent(elems []*QueueOutboundElement, err error) {
	d := peer.getDaita()
	if d == nil || err != nil {
		return
	}
	for _, elem := range elems {
		d.Event(peer, TunnelSent, 0)
		if elem.dummy {
			peer.paddingTx.Add(uint64(len(elem.packet)))
		}
	}
}

func (elem *QueueOutboundElement) outboundDone() {
	if elem.countedFor != nil {
		elem.countedFor.outboundDone()
	}
}

// envPadding is "client" on the phone, "server" on the exit server, unset for no padding; Hopper sets it on both ends.
const envPadding = "NB_DAITA"

// padFromEnv starts this end's padding for a peer once; ConfigurePeer calls it on every update.
func (peer *Peer) padFromEnv() {
	if role := os.Getenv(envPadding); role != "" && !peer.DaitaEnabled() {
		peer.EnablePadding(role)
	}
}

// Counts of packets queued for a peer that a DAITA padding action with the replace flag may stand in for.

func (peer *Peer) getDaita() Daita {
	if d := peer.daita.Load(); d != nil {
		return *d
	}
	return nil
}

func (peer *Peer) DaitaEnabled() bool {
	return peer.daita.Load() != nil
}

// PaddingBytes is the wire bytes of dummy packets sent and received. TxBytes and RxBytes leave them out, loading these
// first: each total is added before its padding count, so the total always holds what was loaded.
func (peer *Peer) PaddingBytes() (tx, rx uint64) {
	return peer.paddingTx.Load(), peer.paddingRx.Load()
}

func (peer *Peer) countOutbound(elem *QueueOutboundElement) {
	elem.countedFor = peer
	peer.outboundPackets.Add(1)
}

// outboundDone saturates instead of panicking like Mullvad's: ZeroAndFlushAll resets the counts while counted packets are still in flight.
func (peer *Peer) outboundDone() {
	saturatingDec(&peer.replacedPackets)
	saturatingDec(&peer.outboundPackets)
}

func (peer *Peer) ReplacedPacketsInc() {
	peer.replacedPackets.Add(1)
}

func (peer *Peer) HasReplaceablePackets() bool {
	return peer.outboundPackets.Load() > peer.replacedPackets.Load()
}

func (peer *Peer) resetOutboundAndReplaced() {
	peer.outboundPackets.Store(0)
	peer.replacedPackets.Store(0)
}

func (peer *Peer) closeDaita() {
	if d := peer.daita.Swap(nil); d != nil {
		(*d).Close()
		tx, rx := peer.PaddingBytes()
		peer.device.log.Verbosef("%v - padding: dummy bytes sent %d, received %d", peer, tx, rx)
	}
}

func saturatingDec(v interface {
	Load() int32
	CompareAndSwap(old, new int32) bool
}) {
	for {
		cur := v.Load()
		if cur <= 0 || v.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}
