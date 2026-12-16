package attest

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/google/go-tpm/tpm2"
	. "github.com/onsi/gomega"
)

var kernel = sha256.Sum256([]byte("a kernel"))

// machine is a TPM in software, on a machine whose boot the tests make up.
type machine struct {
	ek       *ecdh.PrivateKey
	ak       *ecdsa.PrivateKey
	ekPublic tpm2.TPMTPublic
	akPublic tpm2.TPMTPublic
	// From the TPM's maker, if it has one.
	certificate []byte
	log         []byte
	pcrs        [][]byte
}

func newMachine(g Gomega) *machine {
	ek, err := ecdh.P256().GenerateKey(rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	ak, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	m := &machine{ek: ek, ak: ak, ekPublic: tpm2.ECCEKTemplate}
	m.ekPublic.Unique = point(ek.PublicKey())
	akPoint, err := ak.PublicKey.ECDH()
	g.Expect(err).NotTo(HaveOccurred())
	m.akPublic = tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true,
			Restricted: true, SignEncrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA,
					&tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: point(akPoint),
	}
	return m
}

func point(k *ecdh.PublicKey) tpm2.TPMUPublicID {
	raw := k.Bytes()
	return tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: raw[1:33]}, Y: tpm2.TPM2BECCParameter{Buffer: raw[33:]},
	})
}

func (m *machine) id() string {
	sum := sha256.Sum256(tpm2.Marshal(m.ekPublic))
	return hex.EncodeToString(sum[:])
}

// activate is TPM2_ActivateCredential, without checking the HMAC.
func (m *machine) activate(g Gomega, credential, encrypted []byte) []byte {
	seed, err := tpm2.Unmarshal[tpm2.TPM2BData](encrypted)
	g.Expect(err).NotTo(HaveOccurred())
	p, err := tpm2.Unmarshal[tpm2.TPMSECCPoint](seed.Buffer)
	g.Expect(err).NotTo(HaveOccurred())
	ephemeral, err := ecdh.P256().NewPublicKey(slices.Concat([]byte{4}, p.X.Buffer, p.Y.Buffer))
	g.Expect(err).NotTo(HaveOccurred())
	z, err := m.ek.ECDH(ephemeral)
	g.Expect(err).NotTo(HaveOccurred())
	h, err := tpm2.TPMAlgSHA256.Hash()
	g.Expect(err).NotTo(HaveOccurred())
	shared := tpm2.KDFe(h, z, "IDENTITY", p.X.Buffer, m.ek.PublicKey().Bytes()[1:33], 256)
	name, err := tpm2.ObjectName(&m.akPublic)
	g.Expect(err).NotTo(HaveOccurred())
	block, err := aes.NewCipher(tpm2.KDFa(h, shared, "STORAGE", name.Buffer, nil, 128))
	g.Expect(err).NotTo(HaveOccurred())
	id, err := tpm2.Unmarshal[tpm2.TPM2BData](credential)
	g.Expect(err).NotTo(HaveOccurred())
	identity := id.Buffer[2+32:]                                                     // after the HMAC
	cipher.NewCFBDecrypter(block, make([]byte, 16)).XORKeyStream(identity, identity) //nolint:staticcheck // the TPM's
	secret, err := tpm2.Unmarshal[tpm2.TPM2BDigest](identity)
	if err != nil {
		return []byte("not the secret") // it was for another key
	}
	return secret.Buffer
}

func (m *machine) quote(g Gomega, extra []byte) (quote, signature []byte) {
	digest := sha256.Sum256(slices.Concat(m.pcrs...))
	quote = tpm2.Marshal(tpm2.TPMSAttest{
		Magic: tpm2.TPMGeneratedValue, Type: tpm2.TPMSTAttestQuote, ExtraData: tpm2.TPM2BData{Buffer: extra},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
				{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0xff, 0x40, 0}},
			}},
			PCRDigest: tpm2.TPM2BDigest{Buffer: digest[:]},
		}),
	})
	return quote, m.sign(g, quote)
}

func (m *machine) sign(g Gomega, data []byte) []byte {
	digest := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, m.ak, digest[:])
	g.Expect(err).NotTo(HaveOccurred())
	return tpm2.Marshal(tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
			Hash:       tpm2.TPMAlgSHA256,
			SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 32))},
			SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 32))},
		}),
	})
}

type event struct {
	pcr, kind uint32
	data      []byte
	// For a program, whose digest isn't that of the event's data.
	digest []byte
}

// boot replaces the machine's log and PCRs with those of these events, with
// its site in the last PCR.
func (m *machine) boot(site []byte, events []event) {
	m.pcrs = make([][]byte, quotedPCRs)
	for i := range m.pcrs {
		m.pcrs[i] = make([]byte, 32)
	}
	extend := func(pcr int, digest []byte) {
		sum := sha256.Sum256(append(m.pcrs[pcr], digest...))
		m.pcrs[pcr] = sum[:]
	}
	var log bytes.Buffer
	put := func(values ...any) {
		for _, v := range values {
			_ = binary.Write(&log, binary.LittleEndian, v)
		}
	}
	id := append([]byte("Spec ID Event03\x00"), 0, 0, 0, 0, 0, 2, 0, 2, 1, 0, 0, 0, 0x0b, 0, 32, 0, 0)
	put(uint32(0), uint32(3), make([]byte, 20), uint32(len(id)), id)
	for _, e := range events {
		if e.digest == nil {
			sum := sha256.Sum256(e.data)
			e.digest = sum[:]
		}
		put(e.pcr, e.kind, uint32(1), uint16(0x0b), e.digest, uint32(len(e.data)), e.data)
		extend(int(e.pcr), e.digest)
	}
	m.log = log.Bytes()
	digest := sha256.Sum256(site)
	extend(firmwarePCRs, digest[:])
}

var x509GUID = []byte{0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72}

func variable(kind uint32, name string, data []byte) event {
	var b bytes.Buffer
	letters := utf16.Encode([]rune(name))
	b.Write(make([]byte, 16))
	_ = binary.Write(&b, binary.LittleEndian, []uint64{uint64(len(letters)), uint64(len(data))})
	_ = binary.Write(&b, binary.LittleEndian, letters)
	b.Write(data)
	return event{pcr: 7, kind: kind, data: b.Bytes()}
}

func keys(name string, c *x509.Certificate) event {
	size := uint32(16 + len(c.Raw))
	var b bytes.Buffer
	b.Write(x509GUID)
	_ = binary.Write(&b, binary.LittleEndian, []uint32{28 + size, 0, size})
	b.Write(make([]byte, 16))
	b.Write(c.Raw)
	return variable(0x80000001, name, b.Bytes())
}

func verifiedBy(c *x509.Certificate) event {
	return variable(0x800000e0, "db", append(make([]byte, 16), c.Raw...))
}

func separator(pcr uint32) event { return event{pcr: pcr, kind: evSeparator, data: make([]byte, 4)} }

func program(digest [32]byte) event {
	return event{pcr: 4, kind: evEFIBootServicesProgram, data: []byte("a device path"), digest: digest[:]}
}

// world is a site, with a server and an accepted machine that booted as it
// should.
type world struct {
	*machine
	server           *Server
	ours, microsofts *x509.Certificate
	site             []byte
	secrets          Dir
	clock            time.Time
}

func newWorld(t *testing.T, g Gomega) *world {
	w := &world{machine: newMachine(g), secrets: Dir(t.TempDir()), clock: time.Unix(1_800_000_000, 0)}
	w.ours, w.microsofts = certificate(g, "ours"), certificate(g, "Microsoft's")
	w.site = []byte("the site's key")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	policy := Policy{Certificate: w.ours, Kernels: [][32]byte{{1}, kernel}, Site: w.site}
	w.server, err = New(w.secrets, key, policy, nil, slog.New(slog.DiscardHandler))
	g.Expect(err).NotTo(HaveOccurred())
	w.server.now = func() time.Time { return w.clock }
	g.Expect(os.WriteFile(w.file(), []byte(`{"joinToken":"abcdef.0123456789abcdef"}`), 0o600)).To(Succeed())
	w.boot(w.site, w.good())
	return w
}

func (w *world) file() string { return filepath.Join(string(w.secrets), w.id()+".json") }

func certificate(g Gomega, name string) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	g.Expect(err).NotTo(HaveOccurred())
	c, err := x509.ParseCertificate(der)
	g.Expect(err).NotTo(HaveOccurred())
	return c
}

// before is what the firmware logs up to the separators.
func (w *world) before(secureBoot byte, more ...event) []event {
	events := slices.Concat([]event{
		{pcr: 0, kind: 8, data: []byte("the firmware's version")},
		variable(0x80000001, "SecureBoot", []byte{secureBoot}),
		keys("PK", w.ours), keys("KEK", w.ours), keys("db", w.ours),
	}, more)
	for pcr := range uint32(firmwarePCRs) {
		events = append(events, separator(pcr))
	}
	return events
}

func (w *world) good() []event {
	return append(w.before(1),
		event{pcr: 4, kind: evEFIAction, data: []byte("Calling EFI Application from Boot Option")},
		verifiedBy(w.ours), program(kernel))
}

func (w *world) post(path string, body []byte) (int, []byte) {
	mux := http.NewServeMux()
	w.server.Register(mux)
	r := httptest.NewRecorder()
	mux.ServeHTTP(r, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
	return r.Code, r.Body.Bytes()
}

func must(g Gomega, v any) []byte {
	b, err := json.Marshal(v)
	g.Expect(err).NotTo(HaveOccurred())
	return b
}

func (w *world) beginBody(g Gomega) []byte {
	return must(g, beginRequest{
		EndorsementKey: tpm2.Marshal(w.ekPublic), EndorsementCertificate: w.certificate,
		AttestationKey: tpm2.Marshal(w.akPublic), Nonce: bytes.Repeat([]byte{7}, 32),
	})
}

// attest goes through the exchange as a node does, with changes to its last
// request. It returns the secrets, or nil if the server refused.
func (w *world) attest(g Gomega, change func(*finishRequest)) *Secrets {
	begin := w.beginBody(g)
	code, answer := w.post(BeginPath, begin)
	g.Expect(code).To(Equal(http.StatusOK))
	var first beginAnswer
	g.Expect(json.Unmarshal(answer, &first)).To(Succeed())
	secret := w.activate(g, first.Credential, first.Secret)
	g.Expect(secret).To(HaveLen(32))

	extra := sha256.Sum256(append([]byte("crucible attest v1 quote\n"), secret...))
	quote, signature := w.quote(g, extra[:])
	public, ok := w.server.key.Public().(*ecdsa.PublicKey)
	g.Expect(ok).To(BeTrue())
	said := sha256.Sum256(slices.Concat([]byte("crucible attest v1 begin\n"),
		transcript(begin, []byte(first.Session), first.Credential, first.Secret)))
	g.Expect(ecdsa.VerifyASN1(public, said[:], first.Signature)).To(BeTrue())

	req := finishRequest{
		Session: first.Session, Want: []Secret{WantJoinToken}, Quote: quote, Signature: signature,
		PCRs: w.pcrs, EventLog: w.log,
	}
	if change != nil {
		change(&req)
	}
	finish := must(g, req)
	code, sealed := w.post(FinishPath, finish)
	if code != http.StatusOK {
		g.Expect(code).To(Equal(http.StatusForbidden))
		g.Expect(string(sealed)).To(Equal("refused\n"))
		return nil
	}
	var last finishAnswer
	g.Expect(json.Unmarshal(sealed, &last)).To(Succeed())

	h := sha256.New()
	for _, m := range [][]byte{begin, answer, finish} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(m))))
		h.Write(m)
	}
	all := h.Sum(nil)
	digest := sha256.Sum256(slices.Concat([]byte("crucible attest v1 answer\n"), all, last.Sealed))
	g.Expect(ecdsa.VerifyASN1(public, digest[:], last.Signature)).To(BeTrue())
	key, err := hkdf.Key(sha256.New, secret, all, "crucible attest v1 answer", 32)
	g.Expect(err).NotTo(HaveOccurred())
	block, err := aes.NewCipher(key)
	g.Expect(err).NotTo(HaveOccurred())
	gcm, err := cipher.NewGCM(block)
	g.Expect(err).NotTo(HaveOccurred())
	plain, err := gcm.Open(nil, make([]byte, 12), last.Sealed, nil)
	g.Expect(err).NotTo(HaveOccurred())
	var s Secrets
	g.Expect(json.Unmarshal(plain, &s)).To(Succeed())
	return &s
}

func TestANodeGetsItsSecrets(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	g.Expect(w.attest(g, nil)).To(Equal(&Secrets{JoinToken: "abcdef.0123456789abcdef"}))

	// A network card's firmware is Microsoft's, and network boot was tried
	// first.
	w.boot(w.site, append(w.before(1, verifiedBy(w.microsofts)),
		event{pcr: 4, kind: evEFIAction, data: []byte("Calling EFI Application from Boot Option")},
		event{pcr: 4, kind: evEFIAction, data: []byte("Returning from EFI Application from Boot Option")},
		verifiedBy(w.ours), program(kernel)))
	g.Expect(w.attest(g, nil)).NotTo(BeNil())
}

func TestAServerVouchesForANodeThatAttested(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	nonce := bytes.Repeat([]byte{7}, 32)
	vouch := func(req *finishRequest) { req.Want, req.VouchNonce = []Secret{WantVouch}, nonce }
	got := w.attest(g, vouch)
	g.Expect(got).NotTo(BeNil())
	public, ok := w.server.key.Public().(*ecdsa.PublicKey)
	g.Expect(ok).To(BeTrue())
	// node/crates/attest pins the same message.
	said := sha256.Sum256(slices.Concat([]byte("crucible attest v1 vouch\n"), []byte(w.id()), nonce))
	g.Expect(ecdsa.VerifyASN1(public, said[:], got.Vouch)).To(BeTrue())

	for _, bad := range []func(*finishRequest){
		func(req *finishRequest) { req.Want = []Secret{WantVouch} },
		func(req *finishRequest) { req.VouchNonce = nonce },
		func(req *finishRequest) { req.Want, req.VouchNonce = []Secret{WantVouch}, nonce[:31] },
	} {
		g.Expect(w.attest(g, bad)).To(BeNil())
	}
	w.boot([]byte("another site"), w.good())
	g.Expect(w.attest(g, vouch)).To(BeNil(), "it booted something else")
}

func TestWhatANodeBootedIsChecked(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	shim := sha256.Sum256([]byte("shim"))
	for name, events := range map[string][]event{
		"secure boot off":      append(w.before(0), verifiedBy(w.ours), program(kernel)),
		"an old kernel":        append(w.before(1), verifiedBy(w.ours), program(shim)),
		"someone else's":       append(w.before(1), verifiedBy(w.microsofts), program(kernel)),
		"nothing verified":     append(w.before(1, verifiedBy(w.microsofts)), program(kernel)),
		"no program":           append(w.before(1), verifiedBy(w.ours)),
		"no events at all":     nil,
		"an unknown action":    append(w.good(), event{pcr: 4, kind: evEFIAction, data: []byte("Something else")}),
		"an unknown event":     append(w.good(), event{pcr: 4, kind: 0xd, data: []byte("a program")}),
		"another after it too": append(w.good(), program(shim)),
		// Its certificate was used before, so PCR 7 doesn't show the shim. It
		// had our kernel verified, but not started.
		"a shim that loads our kernel": append(w.before(1, verifiedBy(w.microsofts)),
			program(shim), verifiedBy(w.ours), program(kernel)),
		"a shim passed off as a separator": append(w.before(1), verifiedBy(w.ours), program(kernel),
			event{pcr: 4, kind: evSeparator, data: make([]byte, 4), digest: shim[:]}),
		"a shim passed off as an action": append(w.before(1), verifiedBy(w.ours), program(kernel),
			event{pcr: 4, kind: evEFIAction, data: []byte("Calling EFI Application from Boot Option"), digest: shim[:]}),
	} {
		w.boot(w.site, events)
		g.Expect(w.attest(g, nil)).To(BeNil(), name)
	}

	w.boot([]byte("an attacker's key"), w.good())
	g.Expect(w.attest(g, nil)).To(BeNil(), "another site's config")
	w.boot(w.site, w.good())
	closed := sha256.Sum256([]byte("crucible attest closed\n"))
	again := sha256.Sum256(append(w.pcrs[firmwarePCRs], closed[:]...))
	w.pcrs[firmwarePCRs] = again[:]
	g.Expect(w.attest(g, nil)).To(BeNil(), "a node that closed it")

	// The log says nothing of the PCR, which isn't what it would be then.
	w.boot(w.site, w.good()[1:])
	w.pcrs[0] = bytes.Repeat([]byte{1}, 32)
	g.Expect(w.attest(g, nil)).To(BeNil(), "a log that doesn't match")
	w.boot(w.site, slices.DeleteFunc(w.good(), func(e event) bool { return e.pcr == 3 }))
	w.pcrs[3] = bytes.Repeat([]byte{1}, 32)
	g.Expect(w.attest(g, nil)).To(BeNil(), "a PCR left out of the log")
}

func TestAQuoteIsChecked(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	other := newMachine(g)
	other.boot(w.site, w.good())
	fake := func(change func(*tpm2.TPMSAttest)) func(*finishRequest) {
		return func(r *finishRequest) {
			a, err := tpm2.Unmarshal[tpm2.TPMSAttest](r.Quote)
			g.Expect(err).NotTo(HaveOccurred())
			change(a)
			r.Quote = tpm2.Marshal(*a)
			r.Signature = w.sign(g, r.Quote)
		}
	}
	for name, change := range map[string]func(*finishRequest){
		"another machine's":  func(r *finishRequest) { r.Signature = other.sign(g, r.Quote) },
		"an old one":         fake(func(a *tpm2.TPMSAttest) { a.ExtraData.Buffer[0] ^= 1 }),
		"one it didn't make": fake(func(a *tpm2.TPMSAttest) { a.Magic = 0 }),
		"more after it": func(r *finishRequest) {
			r.Quote = append(r.Quote, 0)
			r.Signature = w.sign(g, r.Quote)
		},
		"fewer PCRs": fake(func(a *tpm2.TPMSAttest) {
			q, err := a.Attested.Quote()
			g.Expect(err).NotTo(HaveOccurred())
			q.PCRSelect.PCRSelections[0].PCRSelect = []byte{0xff, 0, 0}
		}),
		"other PCR values": func(r *finishRequest) { r.PCRs = append([][]byte{make([]byte, 32)}, r.PCRs[1:]...) },
		"values run together": func(r *finishRequest) {
			r.PCRs = slices.Concat([][]byte{slices.Concat(r.PCRs[0], r.PCRs[1]), {}}, r.PCRs[2:])
		},
		"no PCR values": func(r *finishRequest) { r.PCRs = nil },
		"no signature":  func(r *finishRequest) { r.Signature = nil },
		"no session":    func(r *finishRequest) { r.Session = "" },
	} {
		g.Expect(w.attest(g, change)).To(BeNil(), name)
	}
}

func TestOnlyAcceptedMachinesWithRealKeysStart(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	refused := func(name string) {
		code, _ := w.post(BeginPath, w.beginBody(g))
		g.Expect(code).To(Equal(http.StatusForbidden), name)
	}
	good := w.akPublic
	for name, change := range map[string]func(*tpm2.TPMAObject){
		// It could sign a quote that someone made up.
		"not restricted":  func(a *tpm2.TPMAObject) { a.Restricted = false },
		"not from a TPM":  func(a *tpm2.TPMAObject) { a.SensitiveDataOrigin = false },
		"can be moved":    func(a *tpm2.TPMAObject) { a.FixedTPM = false },
		"decrypts":        func(a *tpm2.TPMAObject) { a.Decrypt = true },
		"parent can move": func(a *tpm2.TPMAObject) { a.FixedParent = false },
	} {
		change(&w.akPublic.ObjectAttributes)
		refused(name)
		w.akPublic = good
	}
	w.akPublic.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)}, Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
	})
	refused("not a point")
	w.akPublic = good

	w.ekPublic.ObjectAttributes.UserWithAuth = true
	g.Expect(os.WriteFile(w.file(), []byte(`{"joinToken":"x"}`), 0o600)).To(Succeed())
	refused("an endorsement key that isn't one")

	w.machine = newMachine(g)
	refused("a machine nobody accepted")
	code, _ := w.post(BeginPath, bytes.Repeat([]byte(" "), maxBegin+1))
	g.Expect(code).To(Equal(http.StatusBadRequest))
}

func TestASessionEnds(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	g.Expect(w.attest(g, func(r *finishRequest) {
		w.clock = w.clock.Add(sessionTime + time.Second)
	})).To(BeNil(), "too late")

	var body []byte
	g.Expect(w.attest(g, func(r *finishRequest) { body = must(g, *r) })).NotTo(BeNil())
	code, _ := w.post(FinishPath, body)
	g.Expect(code).To(Equal(http.StatusForbidden), "a second time")

	g.Expect(w.attest(g, func(r *finishRequest) {
		g.Expect(os.Remove(w.file())).To(Succeed())
	})).To(BeNil(), "no longer accepted")
	_, err := w.secrets.Secrets(context.Background(), Identity{ID: "../" + w.id()}, []Secret{WantJoinToken})
	g.Expect(err).To(MatchError(ErrNotAccepted))
}

func TestKernelDigest(t *testing.T) {
	g := NewWithT(t)
	f := bytes.Repeat([]byte{7}, 512)
	copy(f, "MZ")
	binary.LittleEndian.PutUint32(f[0x3c:], 64)
	copy(f[64:], "PE\x00\x00\x00")
	binary.LittleEndian.PutUint16(f[88:], 0x20b)
	binary.LittleEndian.PutUint32(f[232:], 480)
	binary.LittleEndian.PutUint32(f[236:], 32)
	want, err := KernelDigest(f)
	g.Expect(err).NotTo(HaveOccurred())
	f[500] ^= 1 // in the signature
	g.Expect(KernelDigest(f)).To(Equal(want))
	f[300] ^= 1
	g.Expect(KernelDigest(f)).NotTo(Equal(want))
	for n := range len(f) {
		_, err := KernelDigest(f[:n])
		g.Expect(err).To(HaveOccurred())
	}
}
