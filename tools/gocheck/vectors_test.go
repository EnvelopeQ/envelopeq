package gocheck

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// reportEnv names the file the report goes to (docs/conformance.md).
const reportEnv = "ENVELOPEQ_CONFORMANCE_REPORT"

// hexBytes is a byte string of the vector files. A JSON null reads as empty.
type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return errors.New("a byte string is not a JSON string")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return errors.New("a byte string is not hex") // the library error quotes the input
	}
	*h = b
	return nil
}

// expected holds the parts of a result that decide which checks a vector asks for.
type expected struct {
	Error   *string `json:"error"`
	Problem *string `json:"problem"`
}

type requestFile struct {
	Service string `json:"service"`
	Server  struct {
		Keys []struct {
			KeyID      hexBytes `json:"key_id"`
			Suite      hexBytes `json:"suite"`
			PublicKey  hexBytes `json:"public_key"`
			PrivateKey hexBytes `json:"private_key"`
		} `json:"keys"`
	} `json:"server"`
	Vectors []requestVector `json:"vectors"`
}

// requestVector is one request. An absent EnvelopeQ-Content-Type (null) reads as the empty
// string, which is what 1.3.2 asks for.
type requestVector struct {
	ID          string   `json:"id"`
	Method      string   `json:"method"`
	Target      string   `json:"target"`
	ContentType string   `json:"envelopeq_content_type"`
	Body        hexBytes `json:"body"`
	Seal        *struct {
		Eseed     hexBytes `json:"eseed"`
		Plaintext hexBytes `json:"plaintext"`
		Info      hexBytes `json:"info"`
		AAD       hexBytes `json:"aad"`
	} `json:"seal"`
	Expected expected `json:"expected"`
}

type responseFile struct {
	Request struct {
		ID     string   `json:"id"`
		Enc    hexBytes `json:"enc"`
		Secret hexBytes `json:"secret"`
	} `json:"request"`
	Vectors []responseVector `json:"vectors"`
}

type responseVector struct {
	ID          string   `json:"id"`
	Status      uint16   `json:"status"`
	ContentType string   `json:"envelopeq_content_type"`
	Body        hexBytes `json:"body"`
	Seal        *struct {
		ResponseNonce hexBytes `json:"response_nonce"`
		Plaintext     hexBytes `json:"plaintext"`
		AEADKey       hexBytes `json:"aead_key"`
		AEADNonce     hexBytes `json:"aead_nonce"`
		AAD           hexBytes `json:"aad"`
	} `json:"seal"`
}

type manifestFile struct {
	Vectors []struct {
		ID string `json:"id"`
	} `json:"vectors"`
}

// load reads one group file of test-vectors/v1.
func load[T any](t *testing.T, group string) *T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "v1", group+".json"))
	if err != nil {
		t.Fatal(err)
	}
	file := new(T)
	if err := json.Unmarshal(data, file); err != nil {
		t.Fatalf("%s.json does not have the expected form", group)
	}
	return file
}

// result is one row of the report. It has no place for bytes (1.7).
type result struct {
	Group  string `json:"group"`
	ID     string `json:"id"`
	Check  string `json:"check"`
	Result string `json:"result"`
	Got    string `json:"got,omitempty"`
	Field  string `json:"field,omitempty"`
	Issue  int    `json:"issue,omitempty"`
}

// TestConformance runs the checks of docs/conformance.md and writes the report. It picks the
// vectors by shape, never by ID, so a new vector is run without a change here.
func TestConformance(t *testing.T) {
	requests := load[requestFile](t, "request")
	responses := load[responseFile](t, "response")
	manifests := load[manifestFile](t, "manifest")

	var results []result
	pending := func(group, id, check string) {
		results = append(results, result{Group: group, ID: id, Check: check, Result: "not_implemented", Issue: 19})
	}
	sealed := func(group, id string, equal bool) {
		r := result{Group: group, ID: id, Check: "seal", Result: "pass"}
		if !equal {
			r.Result, r.Got, r.Field = "fail", "ok", "body"
			t.Errorf("%s seal: wrong body", id)
		}
		results = append(results, r)
	}

	for _, v := range requests.Vectors {
		pending("request", v.ID, "open")
		if v.Seal != nil && v.Expected.Error == nil {
			sealed("request", v.ID, bytes.Equal(sealRequest(t, requests, v).envelope, v.Body))
		}
		switch {
		case v.Expected.Problem != nil:
			pending("request", v.ID, "encrypted_error")
		case v.Expected.Error != nil:
			pending("request", v.ID, "unencrypted_error")
		}
	}
	for _, v := range responses.Vectors {
		pending("response", v.ID, "open")
		if v.Seal != nil {
			sealed("response", v.ID, bytes.Equal(sealResponseVector(t, responses, v).body, v.Body))
		}
	}
	for _, v := range manifests.Vectors {
		pending("manifest", v.ID, "verify")
	}

	path := os.Getenv(reportEnv)
	if path == "" {
		return
	}
	report, err := json.Marshal(map[string]any{
		"report_version": 1,
		"vectors":        "v1",
		"implementation": "gocheck",
		"results":        results,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, report, 0o600); err != nil {
		t.Fatal(err)
	}
}

// sealedRequest is a request sealed again, with the bound values of 1.3.3.
type sealedRequest struct {
	info, aad, envelope []byte
	ctx                 *senderContext
}

// sealRequest seals the vector again from its eseed and plaintext (1.3.4, 5.3).
func sealRequest(t *testing.T, f *requestFile, v requestVector) sealedRequest {
	t.Helper()
	pkR := f.Server.Keys[0].PublicKey // TestServerKeys fails if there is more than one
	hdr := requestHeader(keyID(f.Service, pkR))
	info := requestInfo(hdr)
	aad := requestAAD(v.Method, v.Target, v.ContentType)
	ctx, err := setupBaseS(pkR, v.Seal.Eseed, info)
	if err != nil {
		t.Fatalf("%s: HPKE setup failed", v.ID)
	}
	ct, err := aesGCMSeal(ctx.key, ctx.baseNonce, aad, v.Seal.Plaintext)
	if err != nil {
		t.Fatalf("%s: HPKE seal failed", v.ID)
	}
	return sealedRequest{info, aad, concat(hdr, ctx.enc, ct), ctx}
}

// sealResponseVector seals the vector again from its response nonce and plaintext (5.4).
func sealResponseVector(t *testing.T, f *responseFile, v responseVector) sealedResponse {
	t.Helper()
	r, err := sealResponse(f.Request.Secret, f.Request.Enc, v.Seal.ResponseNonce, v.Status, v.ContentType, v.Seal.Plaintext)
	if err != nil {
		t.Fatalf("%s: response seal failed", v.ID)
	}
	return r
}

// serverKey returns the private key of the server for crypto/hpke.
func serverKey(t *testing.T, f *requestFile) hpke.PrivateKey {
	t.Helper()
	key, err := hpke.MLKEM768X25519().NewPrivateKey(f.Server.Keys[0].PrivateKey)
	if err != nil {
		t.Fatal("the server private key is not valid")
	}
	return key
}

// recipient opens the HPKE context of an envelope with crypto/hpke, which shares no key
// schedule or combiner code with setupBaseS.
func recipient(t *testing.T, f *requestFile, id string, enc, info []byte) *hpke.Recipient {
	t.Helper()
	r, err := hpke.NewRecipient(enc, serverKey(t, f), hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatalf("%s: crypto/hpke rejects enc", id)
	}
	return r
}

func TestServerKeys(t *testing.T) {
	f := load[requestFile](t, "request")
	if n := len(f.Server.Keys); n != 1 {
		t.Fatalf("got %d server keys, want 1: choose the key in sealRequest", n)
	}
	k := f.Server.Keys[0]
	if !bytes.Equal(k.Suite, suite) {
		t.Error("wrong suite")
	}
	if !bytes.Equal(serverKey(t, f).PublicKey().Bytes(), k.PublicKey) {
		t.Error("wrong public_key")
	}
	if !bytes.Equal(keyID(f.Service, k.PublicKey), k.KeyID) {
		t.Error("wrong key_id")
	}
}

// The report has a row only for the positive seals. The requests that fail after the open
// were sealed too, so they are compared here.
func TestEverySealedRequest(t *testing.T) {
	f := load[requestFile](t, "request")
	n := 0
	for _, v := range f.Vectors {
		if v.Seal == nil {
			continue
		}
		n++
		s := sealRequest(t, f, v)
		if !bytes.Equal(s.info, v.Seal.Info) {
			t.Errorf("%s: wrong info", v.ID)
		}
		if !bytes.Equal(s.aad, v.Seal.AAD) {
			t.Errorf("%s: wrong aad", v.ID)
		}
		if !bytes.Equal(s.envelope, v.Body) {
			t.Errorf("%s: wrong body", v.ID)
		}
		ct := s.envelope[headerLen+encLen:]
		pt, err := recipient(t, f, v.ID, s.ctx.enc, s.info).Open(s.aad, ct)
		if err != nil || !bytes.Equal(pt, v.Seal.Plaintext) {
			t.Errorf("%s: crypto/hpke does not open the envelope to the plaintext", v.ID)
		}
	}
	if n != 26 {
		t.Errorf("sealed %d requests, want 26", n)
	}
}

// The response vectors give enc and secret as inputs. Both must come from the request they name.
func TestResponseContext(t *testing.T) {
	requests := load[requestFile](t, "request")
	want := load[responseFile](t, "response").Request
	for _, v := range requests.Vectors {
		if v.ID != want.ID {
			continue
		}
		s := sealRequest(t, requests, v)
		if !bytes.Equal(s.ctx.enc, want.Enc) {
			t.Error("wrong enc")
		}
		secret, err := s.ctx.export(responseLabel, responseNonceLen)
		if err != nil || !bytes.Equal(secret, want.Secret) {
			t.Error("wrong secret")
		}
		secret, err = recipient(t, requests, v.ID, want.Enc, s.info).Export(responseLabel, responseNonceLen)
		if err != nil || !bytes.Equal(secret, want.Secret) {
			t.Error("wrong secret from crypto/hpke")
		}
		return
	}
	t.Error("the request of the response vectors does not exist")
}

func TestEverySealedResponse(t *testing.T) {
	f := load[responseFile](t, "response")
	n := 0
	for _, v := range f.Vectors {
		if v.Seal == nil {
			continue
		}
		n++
		if len(v.Seal.ResponseNonce) != responseNonceLen {
			t.Errorf("%s: wrong length of response_nonce", v.ID)
		}
		r := sealResponseVector(t, f, v)
		for _, c := range []struct {
			name      string
			got, want []byte
		}{
			{"aead_key", r.aeadKey, v.Seal.AEADKey},
			{"aead_nonce", r.aeadNonce, v.Seal.AEADNonce},
			{"aad", r.aad, v.Seal.AAD},
			{"body", r.body, v.Body},
		} {
			if !bytes.Equal(c.got, c.want) {
				t.Errorf("%s: wrong %s", v.ID, c.name)
			}
		}
	}
	if n != 23 {
		t.Errorf("sealed %d responses, want 23", n)
	}
}
