package api

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
)

func decodeBatchDataRequest(w http.ResponseWriter, r *http.Request, value *batch.Batch) bool {
	return decodeBatchDataStages(w, r, value, nil)
}

func decodeBatchDataStages(w http.ResponseWriter, r *http.Request, value *batch.Batch, begin func(string) func()) bool {
	media := r.Header.Get("Content-Type")
	if media != "" {
		var err error
		media, _, err = mime.ParseMediaType(media)
		if err != nil {
			fail(w, http.StatusUnsupportedMediaType, err)
			return false
		}
	}
	if media == "" || media == "application/json" {
		return decodeBatchRequest(w, r, value)
	}
	if media != "application/octet-stream" {
		http.Error(w, "expected JSON or binary batch", http.StatusUnsupportedMediaType)
		return false
	}
	const limit = batch.MaxBatchBytes + 256
	if r.ContentLength > limit {
		http.Error(w, "batch body exceeds limit", http.StatusRequestEntityTooLarge)
		return false
	}
	endRead := func() {}
	if begin != nil {
		endRead = begin("batch_receive_body")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	endRead()
	if err == nil {
		endDecode := func() {}
		if begin != nil {
			endDecode = begin("batch_binary_decode")
		}
		*value, err = batch.Decode(raw)
		endDecode()
	}
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return false
	}
	return true
}

func decodeBatchRequest(w http.ResponseWriter, r *http.Request, dst any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		fail(w, 400, err)
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		http.Error(w, "exactly one JSON value required", 400)
		return false
	}
	return true
}

func (s *Server) acceptBatchData(w http.ResponseWriter, r *http.Request) {
	end := s.node.BeginAdmissionStage("batch_receive_decode")
	defer end()
	var value batch.Batch
	if !decodeBatchDataStages(w, r, &value, s.node.BeginAdmissionStage) {
		return
	}
	end()
	ack, err := s.node.AcceptBatchData(value)
	if err != nil {
		fail(w, 422, err)
		return
	}
	endSend := s.node.BeginAdmissionStage("batch_ack_response_write")
	respond(w, 201, ack)
	endSend()
}

func (s *Server) signBatchManifest(w http.ResponseWriter, r *http.Request) {
	end := s.node.BeginAdmissionStage("manifest_receive_decode")
	defer end()
	var value node.ManifestRequest
	if !decodeBatchRequest(w, r, &value) {
		return
	}
	end()
	ack, err := s.node.SignBatchManifest(value)
	if err != nil {
		fail(w, 422, err)
		return
	}
	respond(w, 201, ack)
}

func (s *Server) acceptCertifiedBundle(w http.ResponseWriter, r *http.Request) {
	end := s.node.BeginAdmissionStage("proof_receive_decode")
	defer end()
	var value dataplane.BundleProof
	if !decodeBatchRequest(w, r, &value) {
		return
	}
	end()
	if err := s.node.AcceptCertifiedBundle(value); err != nil {
		fail(w, 422, err)
		return
	}
	respond(w, 202, map[string]any{"admission": "ACCEPTED", "manifest_hash": value.Manifest.Hash().String(), "transactions": value.Manifest.TotalTransactions, "compact_proposal": false})
}
