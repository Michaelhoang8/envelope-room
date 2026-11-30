// Public-fixture adapter. Published deterministic entropy must never secure real data.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
)

const limit = 1_048_576

type Message struct {
	Data string `json:"data"`
	AAD  string `json:"aad"`
}
type Export struct {
	Context string `json:"context"`
	Length  uint   `json:"length"`
}
type Request struct {
	Schema    int       `json:"schema"`
	Operation string    `json:"operation"`
	Mode      int       `json:"mode"`
	AEAD      int       `json:"aead"`
	Info      string    `json:"info"`
	PkR       string    `json:"pk_r"`
	SkR       string    `json:"sk_r"`
	IkmE      string    `json:"ikm_e"`
	Enc       string    `json:"enc"`
	SkS       string    `json:"sk_s"`
	PkS       string    `json:"pk_s"`
	PSK       string    `json:"psk"`
	PSKID     string    `json:"psk_id"`
	Messages  []Message `json:"messages"`
	Exports   []Export  `json:"exports"`
}
type Step struct {
	Position int     `json:"position"`
	Before   int     `json:"sequence_before"`
	After    int     `json:"sequence_after"`
	Status   string  `json:"status"`
	Data     *string `json:"data"`
}
type Response struct {
	Schema         int      `json:"schema"`
	Implementation string   `json:"implementation"`
	Status         string   `json:"status"`
	Enc            string   `json:"enc"`
	Public         string   `json:"recipient_public"`
	Private        string   `json:"recipient_private_serialized"`
	Steps          []Step   `json:"steps"`
	Exports        []string `json:"exports"`
}

// Reject duplicate fields and null before decoding to Go zero values.
func tree(d *json.Decoder, depth int) (any, error) {
	if depth > 8 {
		return nil, errors.New("JSON nesting bound")
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, errors.New("null is not admitted")
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	if delimiter == '{' {
		result := map[string]any{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if !ok {
				return nil, errors.New("object key")
			}
			if _, exists := result[name]; exists {
				return nil, errors.New("duplicate JSON field")
			}
			value, err := tree(d, depth+1)
			if err != nil {
				return nil, err
			}
			result[name] = value
		}
		_, err = d.Token()
		return result, err
	}
	if delimiter == '[' {
		result := []any{}
		for d.More() {
			value, err := tree(d, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
			if len(result) > 300 {
				return nil, errors.New("array bound")
			}
		}
		_, err = d.Token()
		return result, err
	}
	return nil, errors.New("unexpected JSON delimiter")
}
func fields(value any, names string) error {
	object, ok := value.(map[string]any)
	if !ok {
		return errors.New("expected object")
	}
	keys := strings.Fields(names)
	if len(keys) != len(object) {
		return errors.New("exact field inventory required")
	}
	for _, name := range keys {
		if _, ok := object[name]; !ok {
			return errors.New("missing field: " + name)
		}
	}
	return nil
}
func parse(raw []byte) (Request, error) {
	r := Request{}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, err := tree(d, 0)
	if err != nil {
		return r, err
	}
	if _, err = d.Token(); err != io.EOF {
		return r, errors.New("trailing JSON")
	}
	if err = fields(value, "schema operation mode aead info pk_r sk_r ikm_e enc sk_s pk_s psk psk_id messages exports"); err != nil {
		return r, err
	}
	for _, section := range []string{"messages", "exports"} {
		list, ok := value.(map[string]any)[section].([]any)
		if !ok {
			return r, errors.New("expected array")
		}
		keys := "data aad"
		if section == "exports" {
			keys = "context length"
		}
		for _, entry := range list {
			if err = fields(entry, keys); err != nil {
				return r, err
			}
		}
	}
	err = json.Unmarshal(raw, &r)
	return r, err
}
func decode(value string, max int) ([]byte, error) {
	if len(value) > max*2 || len(value)%2 != 0 {
		return nil, errors.New("hexadecimal length bound")
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, errors.New("lowercase hexadecimal required")
		}
	}
	return hex.DecodeString(value)
}
func key(value string) ([]byte, error) {
	b, err := decode(value, 32)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("key/encapsulation must contain exactly 32 bytes")
	}
	return b, nil
}
func validate(r Request) error {
	if r.Schema != 1 || r.Mode < 0 || r.Mode > 3 || (r.AEAD != 1 && r.AEAD != 3) || (r.Operation != "seal" && r.Operation != "open") {
		return errors.New("unsupported contract/profile")
	}
	if _, err := decode(r.Info, 1024); err != nil {
		return err
	}
	if len(r.Messages) == 0 || len(r.Messages) > 300 || len(r.Exports) > 8 {
		return errors.New("message/export count bound")
	}
	for _, m := range r.Messages {
		if _, err := decode(m.Data, 4112); err != nil {
			return err
		}
		if _, err := decode(m.AAD, 1024); err != nil {
			return err
		}
	}
	for _, e := range r.Exports {
		if _, err := decode(e.Context, 1024); err != nil {
			return err
		}
		if e.Length > 64 {
			return errors.New("export length bound")
		}
	}
	psk, err := decode(r.PSK, 64)
	if err != nil {
		return err
	}
	id, err := decode(r.PSKID, 1024)
	if err != nil {
		return err
	}
	if r.Mode%2 == 1 {
		if len(psk) < 32 || len(id) == 0 {
			return errors.New("PSK modes require at least 32 fixture bytes and a nonempty ID")
		}
	} else if len(psk) > 0 || len(id) > 0 {
		return errors.New("PSK fields forbidden in this mode")
	}
	if r.Operation == "seal" {
		if _, err = key(r.PkR); err != nil {
			return err
		}
		if _, err = key(r.IkmE); err != nil {
			return err
		}
		if r.SkR != "" || r.Enc != "" || r.PkS != "" {
			return errors.New("receiver-only fields in seal request")
		}
		if r.Mode >= 2 {
			_, err = key(r.SkS)
			return err
		}
		if r.SkS != "" {
			return errors.New("authentication key forbidden")
		}
	} else {
		if _, err = key(r.SkR); err != nil {
			return err
		}
		if _, err = key(r.Enc); err != nil {
			return err
		}
		if r.PkR != "" || r.IkmE != "" || r.SkS != "" {
			return errors.New("sender-only fields in open request")
		}
		if r.Mode >= 2 {
			_, err = key(r.PkS)
			return err
		}
		if r.PkS != "" {
			return errors.New("authentication key forbidden")
		}
	}
	return nil
}
func execute(r Request) (Response, error) {
	out := Response{Schema: 1, Implementation: "circl/1.6.5", Status: "completed", Steps: []Step{}, Exports: []string{}}
	suite := hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD(r.AEAD))
	scheme := hpke.KEM_X25519_HKDF_SHA256.Scheme()
	info, _ := decode(r.Info, 1024)
	psk, _ := decode(r.PSK, 64)
	id, _ := decode(r.PSKID, 1024)
	var context hpke.Context
	if r.Operation == "seal" {
		raw, _ := key(r.PkR)
		pk, err := scheme.UnmarshalBinaryPublicKey(raw)
		if err != nil {
			return out, err
		}
		sender, err := suite.NewSender(pk, info)
		if err != nil {
			return out, err
		}
		entropy, _ := key(r.IkmE)
		reader := bytes.NewReader(entropy)
		var auth kem.PrivateKey
		if r.Mode >= 2 {
			raw, _ := key(r.SkS)
			auth, err = scheme.UnmarshalBinaryPrivateKey(raw)
			if err != nil {
				return out, err
			}
		}
		var enc []byte
		var seal hpke.Sealer
		switch r.Mode {
		case 0:
			enc, seal, err = sender.Setup(reader)
		case 1:
			enc, seal, err = sender.SetupPSK(reader, psk, id)
		case 2:
			enc, seal, err = sender.SetupAuth(reader, auth)
		case 3:
			enc, seal, err = sender.SetupAuthPSK(reader, auth, psk, id)
		}
		if err != nil {
			out.Status = "setup_rejected"
			return out, nil
		}
		if reader.Len() != 0 {
			return out, errors.New("unexpected fixture entropy consumption")
		}
		out.Enc = hex.EncodeToString(enc)
		out.Public = r.PkR
		context = seal
		for i, m := range r.Messages {
			data, _ := decode(m.Data, 4112)
			aad, _ := decode(m.AAD, 1024)
			ct, err := seal.Seal(data, aad)
			if err != nil {
				return out, err
			}
			text := hex.EncodeToString(ct)
			out.Steps = append(out.Steps, Step{i, i, i + 1, "sealed", &text})
		}
	} else {
		raw, _ := key(r.SkR)
		sk, err := scheme.UnmarshalBinaryPrivateKey(raw)
		if err != nil {
			return out, err
		}
		receiver, err := suite.NewReceiver(sk, info)
		if err != nil {
			return out, err
		}
		enc, _ := key(r.Enc)
		var auth kem.PublicKey
		if r.Mode >= 2 {
			raw, _ := key(r.PkS)
			auth, err = scheme.UnmarshalBinaryPublicKey(raw)
			if err != nil {
				return out, err
			}
		}
		var open hpke.Opener
		switch r.Mode {
		case 0:
			open, err = receiver.Setup(enc)
		case 1:
			open, err = receiver.SetupPSK(enc, psk, id)
		case 2:
			open, err = receiver.SetupAuth(enc, auth)
		case 3:
			open, err = receiver.SetupAuthPSK(enc, psk, id, auth)
		}
		if err != nil {
			out.Status = "setup_rejected"
			return out, nil
		}
		context = open
		out.Enc = r.Enc
		pub, _ := sk.Public().MarshalBinary()
		priv, _ := sk.MarshalBinary()
		out.Public = hex.EncodeToString(pub)
		out.Private = hex.EncodeToString(priv)
		sequence := 0
		for i, m := range r.Messages {
			data, _ := decode(m.Data, 4112)
			aad, _ := decode(m.AAD, 1024)
			before := sequence
			pt, err := open.Open(data, aad)
			step := Step{Position: i, Before: before, After: before, Status: "authentication_failed"}
			if err == nil {
				sequence++
				text := hex.EncodeToString(pt)
				step.After = sequence
				step.Status = "opened"
				step.Data = &text
			}
			out.Steps = append(out.Steps, step)
		}
	}
	for _, e := range r.Exports {
		contextBytes, _ := decode(e.Context, 1024)
		out.Exports = append(out.Exports, hex.EncodeToString(context.Export(contextBytes, e.Length)))
	}
	return out, nil
}
func run() (Response, error) {
	args := os.Args[1:]
	var input io.Reader = os.Stdin
	if len(args) > 0 {
		if (len(args) != 2 && len(args) != 3) || args[0] != "--request" || (len(args) == 3 && args[2] != "--owned") {
			return Response{}, errors.New("usage: --request fixture.json [--owned]")
		}
		if len(args) == 3 {
			go func() { _, _ = io.Copy(io.Discard, os.Stdin); os.Exit(71) }()
		}
		file, err := os.Open(args[1])
		if err != nil {
			return Response{}, err
		}
		defer file.Close()
		input = file
	}
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil {
		return Response{}, err
	}
	if len(raw) > limit {
		return Response{}, errors.New("request byte bound")
	}
	request, err := parse(raw)
	if err != nil {
		return Response{}, err
	}
	if err = validate(request); err != nil {
		return Response{}, err
	}
	return execute(request)
}
func main() {
	result, err := run()
	if err != nil {
		raw, _ := json.Marshal(map[string]any{"schema": 1, "status": "invalid_request", "error": err.Error()})
		fmt.Println(string(raw))
		os.Exit(2)
	}
	raw, _ := json.Marshal(result)
	fmt.Println(string(raw))
}
