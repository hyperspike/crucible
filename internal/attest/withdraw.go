package attest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

const (
	// WithdrawPath is where a cluster tells a key server that one of its
	// machines is to get no more boot keys.
	WithdrawPath = "/v1/withdraw"

	withdrawLabel  = "crucible keyserver v1 withdraw\n"
	withdrawnLabel = "crucible keyserver v1 withdrawn\n"

	// How far the clocks of the operator and the key server may disagree. A
	// withdrawal replayed within it changes nothing.
	withdrawSkew = 5 * time.Minute
	maxWithdraw  = 4 << 10
)

// A cluster's file is named after it, so its name has to be a file's.
var clusterName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// Withdrawal says that a cluster's machine is to get no more boot keys.
type Withdrawal struct {
	// Cluster is the name of the cluster's file on the key server, without
	// .json. It can withdraw only the machines in that file.
	Cluster string `json:"cluster"`
	Machine string `json:"machine"`
	// Time is when it was made, in Unix time, so that it can't be replayed
	// later.
	Time int64 `json:"time"`
}

// WithdrawRequest is the body of a POST to WithdrawPath.
type WithdrawRequest struct {
	// Withdrawal is a Withdrawal in JSON.
	Withdrawal []byte `json:"withdrawal"`
	// Signature is the cluster's withdraw key's, in ASN.1, over withdrawLabel
	// and Withdrawal, with SHA-256.
	Signature []byte `json:"signature"`
}

// WithdrawAnswer is the key server's answer once the withdrawal is on its disk.
type WithdrawAnswer struct {
	// Signature is the key server's, over withdrawnLabel and the request's
	// Withdrawal, so nothing else can say that it has withdrawn the machine.
	Signature []byte `json:"signature"`
}

// SignWithdrawal makes a request to withdraw a machine.
func SignWithdrawal(key crypto.Signer, w Withdrawal) ([]byte, error) {
	raw, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	signature, err := sign(key, withdrawLabel, raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(WithdrawRequest{Withdrawal: raw, Signature: signature})
}

// Withdraw sends a request from SignWithdrawal to the key server at url, and
// returns nil once that server, whose public key in base64 DER is server, has
// written it to its disk.
func Withdraw(ctx context.Context, client *http.Client, url, server string, request []byte) error {
	public, err := parsePublicKey(server)
	if err != nil {
		return fmt.Errorf("the key server's key: %w", err)
	}
	var sent WithdrawRequest
	if err := json.Unmarshal(request, &sent); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+WithdrawPath, bytes.NewReader(request))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWithdraw))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the key server answered %s", resp.Status)
	}
	var answer WithdrawAnswer
	if err := json.Unmarshal(body, &answer); err != nil {
		return fmt.Errorf("the key server's answer: %w", err)
	}
	digest := sha256.Sum256(append([]byte(withdrawnLabel), sent.Withdrawal...))
	if !ecdsa.VerifyASN1(public, digest[:], answer.Signature) {
		return errors.New("the answer isn't signed with the key server's key")
	}
	return nil
}

// Withdrawals answers clusters that withdraw machines from a KeyStore.
type Withdrawals struct {
	Store *KeyStore
	// Key is the key server's, which signs the answers.
	Key crypto.Signer
	Now func() time.Time
}

// Register adds the endpoint to a mux.
func (w *Withdrawals) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+WithdrawPath, func(rw http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, maxWithdraw))
		if err != nil {
			http.Error(rw, "can't read the request", http.StatusBadRequest)
			return
		}
		log := w.Store.Log.With("path", r.URL.Path, "from", r.RemoteAddr)
		answer, err := w.withdraw(log, body)
		if err != nil {
			log.Warn("refused a withdrawal", "error", err)
			http.Error(rw, "refused", http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write(answer)
	})
}

func (w *Withdrawals) withdraw(log *slog.Logger, body []byte) ([]byte, error) {
	var req WithdrawRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	var what Withdrawal
	if err := decode(req.Withdrawal, &what); err != nil {
		return nil, err
	}
	if !clusterName.MatchString(what.Cluster) || !machineID.MatchString(what.Machine) {
		return nil, errors.New("the name of the cluster or the machine's ID is malformed")
	}
	cluster, _, err := readCluster(filepath.Join(w.Store.Clusters, what.Cluster+".json"))
	if err != nil {
		return nil, fmt.Errorf("cluster %s: %w", what.Cluster, err)
	}
	if len(cluster.WithdrawKey) == 0 {
		return nil, fmt.Errorf("cluster %s has no withdrawKey", what.Cluster)
	}
	public, err := parseP256(cluster.WithdrawKey)
	if err != nil {
		return nil, fmt.Errorf("cluster %s: withdrawKey: %w", what.Cluster, err)
	}
	digest := sha256.Sum256(append([]byte(withdrawLabel), req.Withdrawal...))
	if !ecdsa.VerifyASN1(public, digest[:], req.Signature) {
		return nil, fmt.Errorf("the withdrawal isn't signed with cluster %s's withdraw key", what.Cluster)
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	if at := time.Unix(what.Time, 0); at.Before(now().Add(-withdrawSkew)) || at.After(now().Add(withdrawSkew)) {
		return nil, fmt.Errorf("the withdrawal was made at %s, and it's %s here", at.UTC(), now().UTC())
	}
	// A machine that isn't the cluster's to withdraw gets nothing from it
	// anyway, such as one a person took out of the file already.
	if slices.Contains(cluster.Machines, what.Machine) {
		if err := w.Store.withdraw(what, now()); err != nil {
			return nil, err
		}
	}
	log.Info("withdrew a machine", "cluster", what.Cluster, "machine", what.Machine)
	signature, err := sign(w.Key, withdrawnLabel, req.Withdrawal)
	if err != nil {
		return nil, err
	}
	return json.Marshal(WithdrawAnswer{Signature: signature})
}

// withdrawnFile is what a KeyStore keeps of a withdrawn machine, as
// <machine ID>.withdrawn beside its boot keys.
type withdrawnFile struct {
	Cluster string    `json:"cluster"`
	Time    time.Time `json:"time"`
}

func (k *KeyStore) withdrawnPath(id string) (string, error) {
	if !machineID.MatchString(id) {
		return "", errors.New("a machine ID is 64 characters of lower-case hex")
	}
	return filepath.Join(k.Keys, id+".withdrawn"), nil
}

func (k *KeyStore) withdraw(what Withdrawal, now time.Time) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	path, err := k.withdrawnPath(what.Machine)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	raw, err := json.Marshal(withdrawnFile{Cluster: what.Cluster, Time: now.UTC()})
	if err != nil {
		return err
	}
	return replace(path, string(raw)+"\n")
}

// Withdrawn returns whether a machine was withdrawn. One that was gets no boot
// keys, and keeps none new, whatever the clusters' files say.
func (k *KeyStore) Withdrawn(id string) (bool, error) {
	path, err := k.withdrawnPath(id)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(path) //nolint:gosec // withdrawnPath checked the ID: it's only hex digits
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Restore undoes a withdrawal, which only a person on the key server can do.
// The machine's boot keys were kept, so it gets them again if its cluster's
// file still lists it.
func (k *KeyStore) Restore(id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	path, err := k.withdrawnPath(id)
	if err != nil {
		return err
	}
	if err := os.Remove(path); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("machine %s isn't withdrawn", id)
	} else if err != nil {
		return err
	}
	k.Log.Info("restored a withdrawn machine", "machine", id)
	return nil
}

func sign(key crypto.Signer, label string, message []byte) ([]byte, error) {
	digest := sha256.Sum256(append([]byte(label), message...))
	return key.Sign(rand.Reader, digest[:], crypto.SHA256)
}

func parsePublicKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	return parseP256(der)
}

func parseP256(der []byte) (*ecdsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	public, ok := key.(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return nil, errors.New("it isn't an ECDSA P-256 key")
	}
	return public, nil
}
