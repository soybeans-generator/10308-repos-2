package maya // api.go

import (
   "errors"
   "fmt"
   "io"
   "log"
   "net/http"
   "net/url"

   "41.neocities.org/luna/dash"
   "41.neocities.org/luna/hls"
)

// fetch performs a GET on manifestUrl with headers and returns the body with
// the URL that actually served it. After a redirect the returned URL differs
// from the input, and any relative URL found in the body must resolve against
// it.
func fetch(manifestUrl string, headers map[string]string) ([]byte, *url.URL, error) {
   target, err := url.Parse(manifestUrl)
   if err != nil {
      return nil, nil, err
   }
   return fetchData(target, headers, true)
}

// fetchData performs a GET and returns the body with the URL that actually
// served it. After a redirect the returned URL differs from target, and any
// relative URL found in the body must be resolved against it.
func fetchData(target *url.URL, headers map[string]string, logRequest bool) ([]byte, *url.URL, error) {
   req, err := http.NewRequest(http.MethodGet, target.String(), nil)
   if err != nil {
      return nil, nil, err
   }
   for key, value := range headers {
      req.Header.Set(key, value)
   }
   if logRequest {
      log.Println(req.Method, req.URL)
   }

   resp, err := http.DefaultClient.Do(req)
   if err != nil {
      return nil, nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
      return nil, nil, errors.New(resp.Status)
   }
   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return nil, nil, err
   }
   return body, resp.Request.URL, nil
}

// printStreams prints each stream, separating them with a blank line.
func printStreams[T any](streams []T) {
   for i, stream := range streams {
      if i > 0 {
         fmt.Println()
      }
      fmt.Println(stream)
   }
}

// DrmSystem identifies the DRM scheme used to obtain decryption keys.
type DrmSystem int

const (
   DrmNone DrmSystem = iota
   DrmPlayReady
   DrmWidevine
)

// Manifest says where a manifest lives, what to send for it, and what came
// back: Url and Headers in, Body out. The same Headers then go out with every
// init and media segment.
//
// Url is a string because a Manifest is a CacheValue stored as JSON, and
// url.URL's JSON form loses User and RawPath. Body is a string for the same
// reason: JSON keeps a manifest readable instead of base64.
type Manifest struct {
   Url     string
   Headers map[string]string
   Body    string
}

func (*Manifest) CachePath() string {
   return "maya/Manifest"
}

// DashDownload downloads streamId from the DASH manifest. A nil Options means
// no DRM.
func (m *Manifest) DashDownload(streamId string, options *Options) error {
   base, err := url.Parse(m.Url)
   if err != nil {
      return err
   }
   mpd, err := dash.Parse([]byte(m.Body), base)
   if err != nil {
      return err
   }
   fetchKey, err := options.keyFetcher()
   if err != nil {
      return err
   }
   return downloadDash(mpd, streamId, m.Headers, fetchKey)
}

// DashList downloads the DASH manifest into m.Body and prints its streams.
func (m *Manifest) DashList() error {
   if err := m.Fetch(); err != nil {
      return err
   }
   base, err := url.Parse(m.Url)
   if err != nil {
      return err
   }
   mpd, err := dash.Parse([]byte(m.Body), base)
   if err != nil {
      return err
   }
   return listStreamsDash(mpd)
}

// Fetch downloads m.Url with m.Headers into m.Body, keeping the URL that
// actually served it so relative URLs resolve after a redirect.
func (m *Manifest) Fetch() error {
   body, effective, err := fetch(m.Url, m.Headers)
   if err != nil {
      return err
   }
   m.Url = effective.String()
   m.Body = string(body)
   return nil
}

// HlsDownload downloads streamId from the HLS master playlist. A nil Options
// means no DRM.
func (m *Manifest) HlsDownload(streamId int, options *Options) error {
   base, err := url.Parse(m.Url)
   if err != nil {
      return err
   }
   playlist, err := hls.DecodeMaster(m.Body, base)
   if err != nil {
      return err
   }
   fetchKey, err := options.keyFetcher()
   if err != nil {
      return err
   }
   return downloadHls(playlist, streamId, m.Headers, fetchKey)
}

// HlsList downloads the HLS master playlist into m.Body and prints its
// streams.
func (m *Manifest) HlsList() error {
   if err := m.Fetch(); err != nil {
      return err
   }
   base, err := url.Parse(m.Url)
   if err != nil {
      return err
   }
   playlist, err := hls.DecodeMaster(m.Body, base)
   if err != nil {
      return err
   }
   return listStreamsHls(playlist)
}

// Options configures a download.
type Options struct {
   Drm     DrmSystem
   Device  string
   License func([]byte) ([]byte, error)
}
