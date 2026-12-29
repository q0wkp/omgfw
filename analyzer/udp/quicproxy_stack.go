package udp

import "github.com/q0wkp/omgfw/analyzer/internal/hello"

// quicStack names the QUIC stack whose ClientHello this is, from what each stack fixes and the others do not:
// the TLS library's cipher order, groups and extensions, and the QUIC library's connection ID lengths and
// transport parameters. The traits come from recordings of each program (testdata) and are
// read top to bottom; "unknown" is a stack not recorded.
//
// "chromium" is Chrome's network stack and every program that copies its ClientHello: Hysteria 2 by default,
// Xray's QUIC transports and NaiveProxy. The ClientHello alone does not tell them apart.
func quicStack(ch *hello.ClientHello, dcid, scid int) string {
	firstCipher := uint16(0)
	if len(ch.Ciphers) > 0 {
		firstCipher = ch.Ciphers[0]
	}
	switch {
	case has16(ch.Exts, 0x44cd) || has16(ch.Exts, 0x4469):
		// Application settings (ALPS), which only BoringSSL in Chrome's configuration sends.
		return "chromium"
	case has16(ch.Exts, 0x1c) && has16(ch.Exts, 0x22):
		// Record size limit and delegated credentials: NSS as Firefox configures it.
		return "firefox"
	case has16(ch.Ciphers, 0x1304):
		// TLS_AES_128_CCM_SHA256 in the default list: GnuTLS (ngtcp2's clients built on it).
		return "gnutls"
	case has16(ch.Groups, 0x100) && len(ch.Exts) > 0 && ch.Exts[0] == 0x39:
		// Finite-field groups and the transport parameters first: OpenSSL's own QUIC client (curl, 3.5 on).
		return "openssl"
	case firstCipher == 0x1302 && len(ch.KeyShares) >= 4 && has16(ch.Groups, 0x1e):
		// A key share for every group, x448 among them: aioquic, on Python's cryptography.
		return "aioquic"
	case scid == 20 && dcid == 16:
		// Connection IDs of 16 and 20 bytes: Cloudflare's quiche.
		return "quiche"
	case firstCipher == 0x1302 && !has16(ch.Groups, 0x1e) && !has16(ch.Groups, 0x100):
		// AES-256 first without x448 or finite-field groups: rustls (quinn and the programs built on it).
		return "rustls"
	case firstCipher == 0x1301 && len(ch.Ciphers) == 3 && has16(ch.Groups, 0x1d) && ch.GreaseExts == 0 &&
		!ch.ECH:
		// Go's crypto/tls under quic-go: no GREASE, no ECH, the three TLS 1.3 suites in Go's order.
		return "go"
	}
	return "unknown"
}

func has16(list []uint16, v uint16) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// What the proxy programs write into QUIC's transport parameters and the libraries they are built on do not.
const (
	// quic-go's ceiling for the streams a peer may open, which a program gets by asking for no limit.
	quicGoMaxStreams = 1 << 60
	// The windows of the connection and of a stream that tuic-client and Juicity set.
	tuicConnWindow, tuicStreamWindow       = 20 << 20, 8 << 20
	juicityConnWindow, juicityStreamWindow = 32 << 20, 2 << 20
)

// proxySettings names the proxy program whose own settings a ClientHello's transport parameters carry; ""
// when they are a library's defaults or a browser's. Like the stack, each trait comes from a recording of the
// program (testdata).
//
// "tuic-sing-box": Go's ClientHello and no limit on the unidirectional streams the server may open. TUIC
// carries every UDP packet and every command in a stream of its own, so sing-box's TUIC client lifts the limit;
// an HTTP/3 server opens three (RFC 9114, section 6.2), and quic-go lets it open 100 unless told otherwise.
// "tuic" and "juicity": the receive windows those two clients set, where quinn and quic-go have their own.
func proxySettings(ch *hello.ClientHello, stack string) string {
	conn, stream := ch.TP[hello.TPInitialMaxData], ch.TP[hello.TPInitialMaxStreamBidiL]
	switch {
	case stack == "go" && ch.TP[hello.TPInitialMaxStreamsUni] == quicGoMaxStreams:
		return "tuic-sing-box"
	case stack == "rustls" && conn == tuicConnWindow && stream == tuicStreamWindow:
		return "tuic"
	case stack == "go" && conn == juicityConnWindow && stream == juicityStreamWindow:
		return "juicity"
	}
	return ""
}
