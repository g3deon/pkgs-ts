// Command fuzz-oracle answers, one JSON line per request, what the real Go packages say of an input,
// so the TypeScript differential fuzzers (packages/*/tests/fuzz/diff.ts) can compare the two
// implementations live, on inputs no fixture holds.
//
// It reads JSON lines on stdin and writes one JSON line per request on stdout, in order. Bytes travel
// in hex: encoding/json would turn invalid UTF-8 into U+FFFD, which is exactly the kind of difference
// the fuzzer is looking for. A panic in a Go function is caught and answered as {"panic": "..."}, a
// finding in itself.
//
// Ops:
//
//	version                        Go and Unicode versions (the fold table depends on Unicode)
//	jcs      doc,max               jcs.Canonicalize, jcs.CanonicalizeArgs, approvals.ArgsHash
//	stmt     s                     Statement.Bytes and Statement.Challenge (factors included)
//	receipt  doc                   approvals.ParseReceipt (the statement's factors and the proofs)
//	client   doc,challenge,origins the client-data stage of webauthn.VerifyAssertion: the check that
//	                               failed, "" when the stage passed
//	perm     text                  permissions.Parse
//	req      perm,res              permissions.NewRequirement
//	set      doc,queries,cans,scopes,probes,catalogs
//	                               permissions.ParseSet, MarshalJSON, Allows, Denies, Can, Coverage,
//	                               Denied, and Catalog.CheckSet / Admit for each catalog
//	catalog  doc                   permissions.ParseCatalog
//
// Build it with `just fuzz-diff`, which pins the toolchain (GOTOOLCHAIN=go1.27.4, the version the
// fold table and the static fixtures were made with), against approvals/v0.1.0 (see go.mod).
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
	"unicode"

	"go.g3deon.com/pkgs/approvals"
	"go.g3deon.com/pkgs/approvals/jcs"
	"go.g3deon.com/pkgs/approvals/webauthn"
	"go.g3deon.com/pkgs/permissions"
)

type stmtIn struct {
	Suite        string   `json:"suite"`
	Deployment   string   `json:"deployment"`
	Host         string   `json:"host"`
	Proposal     string   `json:"proposal"`
	Capability   string   `json:"capability"`
	ArgsHash     string   `json:"argsHash"`     // hex
	EvidenceHash string   `json:"evidenceHash"` // hex
	JobVersion   string   `json:"jobVersion"`
	Factors      []string `json:"factors,omitempty"`
	Nonce        string   `json:"nonce"` // hex
	IssuedAt     int64    `json:"issuedAt"`
	ExpiresAt    int64    `json:"expiresAt"`
}

// proofOut is a receipt's factor proof: its type and its bytes in hex.
type proofOut struct {
	Type  string `json:"type"`
	Proof string `json:"proof"`
}

type request struct {
	Op       string      `json:"op"`
	Doc      string      `json:"doc"` // hex
	Max      int         `json:"max"`
	S        *stmtIn     `json:"s"`
	Text     string      `json:"text"`
	Perm     string      `json:"perm"`
	Res      string      `json:"res"`
	Queries  [][2]string `json:"queries"`
	Cans     []string    `json:"cans"`
	Scopes   []string    `json:"scopes"`
	Probes   []string    `json:"probes"`
	Catalogs []string    `json:"catalogs"` // hex

	// client
	Challenge string   `json:"challenge"` // hex
	Origins   []string `json:"origins"`
}

type admitOut struct {
	OK       bool     `json:"ok"`
	Msg      string   `json:"msg,omitempty"`
	CheckSet string   `json:"checkSet"`
	Admitted string   `json:"admitted,omitempty"`
	Refused  []string `json:"refused"`
}

type defOut struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Scopes      []string `json:"scopes"`
}

type response struct {
	Panic string `json:"panic,omitempty"`
	OK    bool   `json:"ok"`
	Msg   string `json:"msg,omitempty"`

	// version
	Go      string `json:"go,omitempty"`
	Unicode string `json:"unicode,omitempty"`

	// jcs
	Canon    string `json:"canon,omitempty"` // hex
	ArgsOK   bool   `json:"argsOk,omitempty"`
	ArgsMsg  string `json:"argsMsg,omitempty"`
	ArgsHash string `json:"argsHash,omitempty"` // hex, approvals.ArgsHash(doc)
	HashMsg  string `json:"hashMsg,omitempty"`

	// stmt
	Bytes     string `json:"bytes,omitempty"`
	Challenge string `json:"challenge,omitempty"` // hex

	// receipt
	KeyID  string     `json:"keyId,omitempty"`
	S      *stmtIn    `json:"s,omitempty"`
	Proofs []proofOut `json:"proofs,omitempty"`

	// client
	Check string `json:"check,omitempty"`

	// perm
	Service string `json:"service,omitempty"`
	Name    string `json:"name,omitempty"`
	Scope   string `json:"scope,omitempty"`

	// set
	Len       int        `json:"len,omitempty"`
	Answers   string     `json:"answers,omitempty"`
	CanBits   string     `json:"cans,omitempty"`
	Coverages []string   `json:"coverages,omitempty"`
	Denied    []string   `json:"denied,omitempty"`
	Admits    []admitOut `json:"admits,omitempty"`

	// catalog
	Definitions []defOut `json:"definitions,omitempty"`
}

func msgOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic("oracle: bad hex in request")
	}
	return b
}

func bits(bs ...bool) string {
	var b strings.Builder
	for _, x := range bs {
		if x {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	return b.String()
}

func doJCS(q request) response {
	doc := unhex(q.Doc)
	var r response
	canon, err := jcs.Canonicalize(doc, q.Max)
	r.OK, r.Msg = err == nil, msgOf(err)
	if err == nil {
		r.Canon = hex.EncodeToString(canon)
	}
	_, err = jcs.CanonicalizeArgs(doc, q.Max)
	r.ArgsOK, r.ArgsMsg = err == nil, msgOf(err)
	h, err := approvals.ArgsHash(doc)
	if err == nil {
		r.ArgsHash = hex.EncodeToString(h[:])
	} else {
		r.HashMsg = msgOf(err)
	}
	return r
}

func toStatement(in *stmtIn) approvals.Statement {
	var s approvals.Statement
	s.Suite, s.Deployment, s.Host, s.Proposal = in.Suite, in.Deployment, in.Host, in.Proposal
	s.Capability, s.JobVersion, s.Factors = in.Capability, in.JobVersion, in.Factors
	// A hash of another length than 32 cannot be a [32]byte: the TypeScript side refuses it as
	// invalid_call, and the driver only sends 32-byte hashes here.
	copy(s.ArgsHash[:], unhex(in.ArgsHash))
	copy(s.EvidenceHash[:], unhex(in.EvidenceHash))
	s.Nonce = unhex(in.Nonce)
	s.IssuedAt = time.Unix(in.IssuedAt, 0).UTC()
	s.ExpiresAt = time.Unix(in.ExpiresAt, 0).UTC()
	return s
}

func fromStatement(s approvals.Statement) *stmtIn {
	return &stmtIn{
		Suite: s.Suite, Deployment: s.Deployment, Host: s.Host, Proposal: s.Proposal,
		Capability: s.Capability, JobVersion: s.JobVersion, Factors: s.Factors,
		ArgsHash: hex.EncodeToString(s.ArgsHash[:]), EvidenceHash: hex.EncodeToString(s.EvidenceHash[:]),
		Nonce: hex.EncodeToString(s.Nonce), IssuedAt: s.IssuedAt.Unix(), ExpiresAt: s.ExpiresAt.Unix(),
	}
}

func doStmt(q request) response {
	s := toStatement(q.S)
	var r response
	b, err := s.Bytes()
	r.OK, r.Msg = err == nil, msgOf(err)
	if err == nil {
		r.Bytes = string(b)
		c, err := s.Challenge()
		if err != nil {
			panic("Challenge failed after Bytes succeeded")
		}
		r.Challenge = hex.EncodeToString(c)
	}
	return r
}

func doReceipt(q request) response {
	rc, err := approvals.ParseReceipt(unhex(q.Doc))
	r := response{OK: err == nil, Msg: msgOf(err)}
	if err == nil {
		r.KeyID = rc.KeyID
		r.S = fromStatement(rc.Statement)
		for _, f := range rc.Factors {
			r.Proofs = append(r.Proofs, proofOut{Type: f.Type, Proof: hex.EncodeToString(f.Proof)})
		}
	}
	return r
}

// clientKey is any P-256 key: the client-data stage runs before the signature is looked at, and a
// dummy assertion never gets that far.
var clientKey = func() *ecdsa.PublicKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &k.PublicKey
}()

// doClient runs webauthn.VerifyAssertion on the client data with a dummy authenticator data and
// signature, and answers the client-data check that failed: "" when the stage passed and the next
// one (authenticatorData) refused the dummy.
func doClient(q request) response {
	_, err := webauthn.VerifyAssertion(
		webauthn.Assertion{ClientDataJSON: unhex(q.Doc), AuthenticatorData: []byte{1}, Signature: []byte{1}},
		clientKey,
		webauthn.Options{Challenge: unhex(q.Challenge), RPID: "example.org", Origins: q.Origins, RequireUV: true},
	)
	if err == nil {
		panic("a dummy assertion verified")
	}
	_, rest, found := strings.Cut(err.Error(), " check=")
	if !found {
		// Not a client-data answer (an invalid call): the driver compares the message.
		return response{Msg: err.Error()}
	}
	check, _, _ := strings.Cut(rest, " ")
	if check == "authenticatorData" {
		check = ""
	}
	return response{OK: check == "", Check: check}
}

func doPerm(q request) response {
	p, err := permissions.Parse(q.Text)
	r := response{OK: err == nil, Msg: msgOf(err)}
	if err == nil {
		r.Service, r.Name, r.Scope = p.Service(), p.Name(), p.Scope()
	}
	return r
}

func doReq(q request) response {
	_, err := permissions.NewRequirement(q.Perm, q.Res)
	return response{OK: err == nil, Msg: msgOf(err)}
}

func doSet(q request) response {
	set, err := permissions.ParseSet(unhex(q.Doc))
	r := response{OK: err == nil, Msg: msgOf(err)}
	if err != nil {
		return r
	}
	b, err := json.Marshal(set)
	if err != nil {
		panic("MarshalJSON: " + err.Error())
	}
	r.Canon = string(b)
	r.Len = set.Len()

	// answers: per query, 'x' when NewRequirement refuses it, else two digits (not owned, owned),
	// each 0..3 = allows | denies<<1.
	var a strings.Builder
	for _, qq := range q.Queries {
		req, err := permissions.NewRequirement(qq[0], qq[1])
		if err != nil {
			a.WriteByte('x')
			continue
		}
		for _, owned := range []bool{false, true} {
			rr := req.Owned(owned)
			n := 0
			if permissions.Allows(set, rr) {
				n |= 1
			}
			if permissions.Denies(set, rr) {
				n |= 2
			}
			a.WriteByte(byte('0' + n))
		}
	}
	r.Answers = a.String()

	var cans []bool
	for _, t := range q.Cans {
		cans = append(cans, set.Can(t))
	}
	r.CanBits = bits(cans...)

	r.Coverages = []string{}
	r.Denied = []string{}
	for _, s := range q.Scopes {
		cv := set.Coverage(s)
		d := set.Denied(s)
		var probes []bool
		for _, p := range q.Probes {
			probes = append(probes, cv.Covers(p, false), cv.Covers(p, true), d.Covers(p))
		}
		r.Coverages = append(r.Coverages, fmt.Sprintf("%s|%s|%s|%s", cv.Extent(),
			strings.Join(cv.Resources(), ","), strings.Join(cv.Except(), ","), bits(probes...)))
		r.Denied = append(r.Denied, fmt.Sprintf("%v|%s", d.All(), strings.Join(d.Resources(), ",")))
	}

	for _, c := range q.Catalogs {
		cat, err := permissions.ParseCatalog(unhex(c))
		if err != nil {
			r.Admits = append(r.Admits, admitOut{Msg: msgOf(err), Refused: []string{}})
			continue
		}
		ao := admitOut{OK: true, CheckSet: msgOf(cat.CheckSet(set)), Refused: []string{}}
		admitted, refused, err := cat.Admit(set)
		if err != nil {
			panic("Admit on a parsed catalog: " + err.Error())
		}
		ab, _ := json.Marshal(admitted)
		ao.Admitted = string(ab)
		for _, rf := range refused {
			ao.Refused = append(ao.Refused, rf.Permission+"|"+rf.Reason)
		}
		r.Admits = append(r.Admits, ao)
	}
	return r
}

func doCatalog(q request) response {
	cat, err := permissions.ParseCatalog(unhex(q.Doc))
	r := response{OK: err == nil, Msg: msgOf(err)}
	if err == nil {
		r.Service = cat.Service()
		r.Definitions = []defOut{}
		for _, d := range cat.Permissions() {
			sc := d.Scopes
			if sc == nil {
				sc = []string{}
			}
			r.Definitions = append(r.Definitions, defOut{Name: d.Name, Description: d.Description, Scopes: sc})
		}
	}
	return r
}

func answer(line []byte) (r response) {
	defer func() {
		if p := recover(); p != nil {
			r = response{Panic: fmt.Sprint(p)}
		}
	}()
	var q request
	if err := json.Unmarshal(line, &q); err != nil {
		return response{Panic: "oracle: bad request: " + err.Error()}
	}
	switch q.Op {
	case "version":
		return response{OK: true, Go: runtime.Version(), Unicode: unicode.Version}
	case "jcs":
		return doJCS(q)
	case "stmt":
		return doStmt(q)
	case "receipt":
		return doReceipt(q)
	case "client":
		return doClient(q)
	case "perm":
		return doPerm(q)
	case "req":
		return doReq(q)
	case "set":
		return doSet(q)
	case "catalog":
		return doCatalog(q)
	}
	return response{Panic: "oracle: unknown op " + q.Op}
}

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	for {
		line, err := in.ReadBytes('\n')
		if len(strings.TrimSpace(string(line))) > 0 {
			if e := enc.Encode(answer(line)); e != nil {
				fmt.Fprintln(os.Stderr, "oracle:", e)
				os.Exit(1)
			}
		}
		// Flush when the driver has nothing more queued: a batch is answered in one write.
		if err != nil || in.Buffered() == 0 {
			if e := out.Flush(); e != nil {
				os.Exit(1)
			}
		}
		if err != nil {
			return
		}
	}
}
