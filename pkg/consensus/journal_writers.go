package consensus

import "errors"

func KeepJournalWritersOpen(votes *VoteGuard, proposals *ProposalStore) func() error {
	closeVotes := votes.wal.KeepWriterOpen()
	closeProposals := proposals.wal.KeepWriterOpen()
	return func() error { return errors.Join(closeVotes(), closeProposals()) }
}
