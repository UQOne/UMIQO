package p2p

import (
	"bufio"
	"context"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
)

func (t *TCP) readLoop(ctx context.Context, peer *tcpPeer, reader *bufio.Reader) {
	defer func() {
		t.reportSyncTransportFailure(peer.address)
		if t.handlers.OnPeerDisconnected != nil {
			t.handlers.OnPeerDisconnected(ctx, peer.id)
		}
		peer.close()
		t.mu.Lock()
		if t.peers[peer.address] == peer {
			delete(t.peers, peer.address)
		}
		t.mu.Unlock()
	}()
	for {
		msg, frameSize, err := t.decodeWire(reader)
		if err != nil {
			if strings.Contains(err.Error(), "too large") || strings.Contains(err.Error(), "invalid P2P frame") || strings.Contains(err.Error(), "unsupported P2P frame") || strings.Contains(err.Error(), "unknown P2P message") {
				t.reportSyncInvalidTransportFailure(peer.address)
			}
			return
		}
		atomic.AddUint64(&t.bytesReceived, uint64(frameSize))
		t.recordFrameRead(msg.Type, frameSize)
		if t.networkDisabled.Load() {
			continue
		}
		delay := time.Duration(atomic.LoadInt64(&t.inboundDelayNS))
		if delay > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
		if peer.revoked.Load() {
			return
		}
		if msg.Type == "node_challenge" || msg.Type == "node_proof" {
			if t.cfg.AuthorizeNode == nil || !peer.respondProof(msg, time.Now()) {
				return
			}
			continue
		}
		if peer.syncOnly.Load() && msg.Type != "finalized_blocks" {
			continue
		}
		if t.cfg.SyncFollower {
			switch msg.Type {
			case "peers", "tx", "get_blocks", "finalized", "finalized_blocks":
			default:
				continue
			}
		}
		switch msg.Type {
		case "peers":
			t.learnFrom(peer, msg.Peers)
		case "tx":
			if msg.Transaction != nil {
				t.dispatchTransaction(*msg.Transaction, peer.id, peer.address, frameSize)
			}
		case "block":
			if msg.Block != nil && msg.Block.Verify() == nil {
				t.handleBlock(ctx, *msg.Block, peer.address)
			}
		case "get_blocks":
			if t.handlers.FinalizedFrom != nil {
				t.serveFinalizedRange(peer, msg)
			} else if t.handlers.BlocksFrom != nil {
				_ = peer.send(wireMessage{Type: "blocks", Blocks: t.handlers.BlocksFrom(msg.FromHeight, 256)})
			}
		case "blocks":
			for _, b := range msg.Blocks {
				if b.Verify() != nil {
					return
				}
				t.handleBlock(ctx, b, peer.address)
			}
		case "proposal":
			if msg.Proposal == nil {
				continue
			} else if verifyErr := verifyProposalTransport(*msg.Proposal); verifyErr != nil {
				log.Printf(
					"p2p consensus reject peer=%s type=proposal height=%d round=%d reason=%v",
					peer.id,
					msg.Proposal.Message.Height,
					msg.Proposal.Message.Round,
					verifyErr,
				)
			} else {
				t.handleConsensus(proposalTransportID(*msg.Proposal), msg, peer.address, func() error {
					if t.handlers.OnProposal != nil {
						return t.handlers.OnProposal(ctx, *msg.Proposal)
					}
					return nil
				})
			}
		case "vote":
			if msg.Vote != nil && msg.Vote.Verify() == nil {
				t.handleConsensus(msg.Vote.ID(), msg, peer.address, func() error {
					if t.handlers.OnVote != nil {
						return t.handlers.OnVote(ctx, *msg.Vote)
					}
					return nil
				})
			}
		case "collector_vote":
			if msg.Vote != nil && msg.CollectorID == t.cfg.NodeID && msg.Vote.Verify() == nil {
				t.handleTargetedConsensus(msg.Vote.ID(), func() error {
					if t.handlers.OnCollectorVote != nil {
						return t.handlers.OnCollectorVote(ctx, *msg.Vote, time.Unix(0, msg.VoteSentAtNS).UTC())
					}
					if t.handlers.OnVote != nil {
						return t.handlers.OnVote(ctx, *msg.Vote)
					}
					return nil
				})
			}
		case "certificate":
			if msg.Certificate != nil {
				receivedAt := time.Now().UTC()
				id := certificateID(*msg.Certificate)
				t.handleTargetedConsensus(id, func() error {
					timing := ControlMessageTiming{ReceivedAt: receivedAt, SourcePeer: peer.id}
					if msg.ControlBuiltAtNS > 0 {
						timing.BuiltAt = time.Unix(0, msg.ControlBuiltAtNS).UTC()
					}
					var handleErr error
					if t.handlers.OnCertificateTimed != nil {
						handleErr = t.handlers.OnCertificateTimed(ctx, *msg.Certificate, timing)
					} else if t.handlers.OnCertificate != nil {
						handleErr = t.handlers.OnCertificate(ctx, *msg.Certificate)
					}
					return handleErr
				})
			}
		case "evidence":
			if msg.Evidence != nil && msg.Evidence.Verify() == nil {
				t.handleConsensus(evidenceID(*msg.Evidence), msg, peer.address, func() error {
					if t.handlers.OnEvidence != nil {
						return t.handlers.OnEvidence(ctx, *msg.Evidence)
					}
					return nil
				})
			}
		case "finalized":
			if msg.Finalized != nil {
				if t.cfg.SyncFollower && t.handlers.Height != nil {
					next := t.handlers.Height() + 1
					height := msg.Finalized.Block.Header.Height
					if height > next {
						_ = t.RequestFinalizedFrom(ctx, next)
					} else if height == next && t.handlers.OnFinalizedFrom != nil {
						t.handleTargetedConsensus(finalizedID(*msg.Finalized), func() error {
							return t.handlers.OnFinalizedFrom(ctx, peer.id, *msg.Finalized)
						})
					}
					continue
				}
				t.handleConsensus(finalizedID(*msg.Finalized), msg, peer.address, func() error {
					if t.handlers.OnFinalizedFrom != nil {
						return t.handlers.OnFinalizedFrom(ctx, peer.id, *msg.Finalized)
					}
					if t.handlers.OnFinalized != nil {
						return t.handlers.OnFinalized(ctx, *msg.Finalized)
					}
					return nil
				})
			}
		case "finalized_blocks":
			if t.handlers.OnFinalizedRange != nil {
				t.handleSyncPage(ctx, peer.address, msg)
				continue
			}
			for _, entry := range msg.FinalizedBlocks {
				if t.handlers.OnFinalized != nil {
					if err := t.handlers.OnFinalized(ctx, entry); err != nil {
						return
					}
				}
			}
		case "batch_cert_inventory":
			if msg.CertificateInventory != nil && t.handlers.OnCertificateInventory != nil {
				_ = t.handlers.OnCertificateInventory(ctx, peer.id, *msg.CertificateInventory)
			}
		case "batch_cert_need":
			if msg.CertificateNeed != nil && t.handlers.OnCertificateNeed != nil {
				_ = t.handlers.OnCertificateNeed(ctx, peer.id, *msg.CertificateNeed)
			}
		case "batch_offer":
			if msg.BatchOffer != nil {
				if t.handlers.OnBatchOffer != nil {
					_ = t.handlers.OnBatchOffer(ctx, peer.id, *msg.BatchOffer)
				}
			}
		case "batch_request":
			if msg.BatchRequest != nil {
				t.handleBatch(msg.BatchRequest.MessageID, func() error {
					if t.handlers.OnBatchRequest != nil {
						return t.handlers.OnBatchRequest(ctx, peer.id, *msg.BatchRequest)
					}
					return nil
				})
			}
		case "batch_chunk":
			if msg.BatchChunk != nil && t.handlers.OnBatchChunk != nil {
				_ = t.handlers.OnBatchChunk(ctx, peer.id, *msg.BatchChunk)
			}
		case "batch_transfer_complete":
			if msg.BatchComplete != nil {
				t.handleBatch(msg.BatchComplete.MessageID, func() error {
					if t.handlers.OnBatchComplete != nil {
						return t.handlers.OnBatchComplete(ctx, peer.id, *msg.BatchComplete)
					}
					return nil
				})
			}
		case "bundle_ready_ack":
			if msg.BatchBlob != nil && t.handlers.OnBatchBlob != nil {
				_ = t.handlers.OnBatchBlob(ctx, peer.id, msg.Type, *msg.BatchBlob)
			}
		case "batch_availability_ack", "batch_certificate", "bundle_manifest", "bundle_certificate":
			if msg.BatchBlob != nil {
				t.handleBatch(msg.BatchBlob.MessageID, func() error {
					if t.handlers.OnBatchBlob != nil {
						return t.handlers.OnBatchBlob(ctx, peer.id, msg.Type, *msg.BatchBlob)
					}
					return nil
				})
			}
		case "get_batch":
			if msg.GetBatch != nil {
				t.handleBatch(msg.GetBatch.MessageID, func() error {
					if t.handlers.OnGetBatch != nil {
						return t.handlers.OnGetBatch(ctx, peer.id, *msg.GetBatch)
					}
					return nil
				})
			}
		case "batch_not_found":
			if msg.BatchNotFound != nil {
				t.handleBatch(msg.BatchNotFound.MessageID, func() error {
					if t.handlers.OnBatchNotFound != nil {
						return t.handlers.OnBatchNotFound(ctx, peer.id, *msg.BatchNotFound)
					}
					return nil
				})
			}
		}
	}
}

func (t *TCP) handleBatch(id core.Hash, handler func() error) {
	t.mu.Lock()
	if _, exists := t.seenBatch[id]; exists {
		t.mu.Unlock()
		return
	}
	t.seenBatch[id] = struct{}{}
	t.mu.Unlock()
	if err := handler(); err != nil {
		t.mu.Lock()
		delete(t.seenBatch, id)
		t.mu.Unlock()
	}
}

func (t *TCP) handleConsensus(id core.Hash, msg wireMessage, source string, handler func() error) {
	t.mu.Lock()
	if _, ok := t.seenConsensus[id]; ok {
		t.mu.Unlock()
		return
	}
	t.seenConsensus[id] = struct{}{}
	t.mu.Unlock()
	if handler() != nil {
		t.mu.Lock()
		delete(t.seenConsensus, id)
		t.mu.Unlock()
		return
	}
	t.broadcast(msg, source)
}

func (t *TCP) handleTargetedConsensus(id core.Hash, handler func() error) {
	t.mu.Lock()
	if _, ok := t.seenConsensus[id]; ok {
		t.mu.Unlock()
		return
	}
	t.seenConsensus[id] = struct{}{}
	t.mu.Unlock()
	if err := handler(); err != nil {
		t.mu.Lock()
		delete(t.seenConsensus, id)
		t.mu.Unlock()
	}
}

func (t *TCP) handleTx(ctx context.Context, tx core.Transaction, source string) {
	id := tx.ID()
	if !t.reserveTransaction(id) {
		return
	}
	defer t.releaseTransaction(id)
	if t.handlers.OnTransaction != nil {
		if err := t.handlers.OnTransaction(ctx, tx); err != nil {
			return
		}
	}
	if t.markTransactionAccepted(id) {
		t.broadcast(wireMessage{Type: "tx", Transaction: &tx}, source)
	}
}

func (t *TCP) handleBlock(ctx context.Context, b core.Block, source string) {
	id := b.Hash()
	t.mu.Lock()
	if _, ok := t.seenBlocks[id]; ok {
		t.mu.Unlock()
		return
	}
	t.seenBlocks[id] = struct{}{}
	t.mu.Unlock()
	if t.handlers.OnBlock != nil {
		if err := t.handlers.OnBlock(ctx, b); err != nil {
			return
		}
	}
	t.broadcast(wireMessage{Type: "block", Block: &b}, source)
}
