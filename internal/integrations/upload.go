package integrations

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// uploadOpts is ctx.http.upload: the core downloads a file and posts it as a
// multipart form to the device. Scripts never hold the bytes (goja strings are not
// binary safe); both URLs must be allowed hosts of the integration.
type uploadOpts struct {
	From struct {
		URL      string            `json:"url"`
		Headers  map[string]string `json:"headers"`
		MaxBytes int64             `json:"maxBytes"`
	} `json:"from"`
	URL      string            `json:"url"`
	Field    string            `json:"field"`
	Filename string            `json:"filename"`
	Headers  map[string]string `json:"headers"`
	Timeout  int               `json:"timeout"`
	Insecure bool              `json:"insecure"`
}

func (c *call) checkURL(raw, what string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		c.throw("http.upload: invalid %s URL %q", what, raw)
	}
	if !c.allowedHost(u.Hostname()) {
		c.throw("http.upload: %s is not in this integration's allowed hosts", u.Hostname())
	}
	return u
}

func (c *call) uploadClient(insecure bool) *http.Client {
	return &http.Client{
		Transport: c.host.transport(insecure),
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 5 || !c.allowedHost(r.URL.Hostname()) {
				return fmt.Errorf("redirect to %s, which is not allowed", r.URL.Hostname())
			}
			return nil
		},
	}
}

// httpUpload returns {status, body, size} of the upload. Download limit: maxBytes,
// default 16 MB, at most 64 MB.
func (c *call) httpUpload(o uploadOpts) map[string]any {
	from := c.checkURL(o.From.URL, "download")
	to := c.checkURL(o.URL, "upload")
	if o.Field == "" {
		o.Field = "file"
	}
	if o.Filename == "" {
		o.Filename = from.Path[strings.LastIndex(from.Path, "/")+1:]
	}
	limit := o.From.MaxBytes
	if limit <= 0 {
		limit = 16 << 20
	}
	if limit > 64<<20 {
		limit = 64 << 20
	}
	timeout := time.Duration(o.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(c.ctx, timeout)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "GET", from.String(), nil)
	for k, v := range o.From.Headers {
		req.Header.Set(k, v)
	}
	downClient := c.uploadClient(false)
	defer downClient.CloseIdleConnections()
	resp, err := downClient.Do(req)
	if err != nil {
		c.throw("http.upload download: %v", err)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	resp.Body.Close()
	if err != nil {
		c.throw("http.upload download: %v", err)
	}
	if resp.StatusCode != 200 {
		c.throw("http.upload download %s: HTTP %d", from.Host, resp.StatusCode)
	}
	if int64(len(data)) > limit {
		c.throw("http.upload: the file is larger than %d bytes", limit)
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, _ := mw.CreateFormFile(o.Field, o.Filename)
	_, _ = part.Write(data)
	_ = mw.Close()
	up, _ := http.NewRequestWithContext(ctx, "POST", to.String(), bytes.NewReader(buf.Bytes()))
	up.Header.Set("Content-Type", mw.FormDataContentType())
	up.ContentLength = int64(buf.Len())
	for k, v := range o.Headers {
		up.Header.Set(k, v)
	}
	upClient := c.uploadClient(o.Insecure)
	defer upClient.CloseIdleConnections()
	res, err := upClient.Do(up)
	if err != nil {
		// Devices often reboot into the new firmware before the answer is complete.
		if errors.Is(err, io.EOF) || strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "connection reset") {
			return map[string]any{"status": 0, "body": "", "size": len(data), "error": err.Error()}
		}
		c.throw("http.upload %s: %v", to.Host, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return map[string]any{"status": res.StatusCode, "body": string(body), "size": len(data)}
}
