package main

import (
   "bytes"
   "encoding/json/v2"
   "flag"
   "fmt"
   "log"
   "net/http"
   "net/url"
   "strconv"
   "strings"
   "time"
)

// groupThousands inserts commas as thousands separators: 1234567 -> "1,234,567".
func groupThousands(number int) string {
   digits := strconv.Itoa(number)
   if len(digits) <= 3 {
      return digits
   }

   head := len(digits) % 3
   if head == 0 {
      head = 3
   }

   var grouped strings.Builder
   grouped.Grow(len(digits) + len(digits)/3)
   grouped.WriteString(digits[:head])
   for i := head; i < len(digits); i += 3 {
      grouped.WriteByte(',')
      grouped.WriteString(digits[i : i+3])
   }
   return grouped.String()
}

func main() {
   log.SetFlags(log.Ltime)

   videoURL := flag.String("u", "", "video URL, e.g. https://www.youtube.com/watch?v=9bZkp7q19f0")
   flag.Parse()
   if *videoURL == "" {
      flag.Usage()
      return
   }

   if err := reportViews(*videoURL); err != nil {
      log.Print(err)
   }
}

// reportViews resolves rawURL to a video ID, fetches that video's player
// response, and logs its yearly view rate.
func reportViews(rawURL string) error {
   videoID, err := videoIDFromURL(rawURL)
   if err != nil {
      return err
   }

   player, err := fetchPlayer(videoID)
   if err != nil {
      return err
   }

   // The response carries both of these as strings, so both get converted here.
   published, err := time.Parse(time.RFC3339, player.Microformat.PlayerMicroformatRenderer.PublishDate)
   if err != nil {
      return fmt.Errorf("publish date: %w", err)
   }

   viewCount, err := strconv.Atoi(player.VideoDetails.ViewCount)
   if err != nil {
      return fmt.Errorf("view count: %w", err)
   }
   log.Println("publish", published)

   views := viewsPerYear(viewCount, published, time.Now())

   log.Println("video ID", player.VideoDetails.VideoID)
   log.Println("limit", groupThousands(10_000_000))
   log.Println("views", groupThousands(views))
   return nil
}

// videoIDFromURL extracts the "v" query parameter from a watch URL. A missing
// "v" and an empty "v" both yield an error.
func videoIDFromURL(rawURL string) (string, error) {
   parsed, err := url.Parse(rawURL)
   if err != nil {
      return "", fmt.Errorf("parse URL %q: %w", rawURL, err)
   }

   videoID := parsed.Query().Get("v")
   if videoID == "" {
      return "", fmt.Errorf("no video ID in %q: \"v\" parameter missing or empty", rawURL)
   }
   return videoID, nil
}

// viewsPerYear divides views by the video's age in years, measured from
// published to now.
func viewsPerYear(views int, published, now time.Time) int {
   years := now.Sub(published).Hours() / 24 / 365
   return int(float64(views) / years)
}

type clientInfo struct {
   AndroidSdkVersion int    `json:"androidSdkVersion"`
   ClientName        string `json:"clientName"`
   ClientVersion     string `json:"clientVersion"`
   OsVersion         string `json:"osVersion"`
}

type playerContext struct {
   Client clientInfo `json:"client"`
}

// playerRequest is the body of a /youtubei/v1/player call. The inner types are
// named rather than anonymous so the body can be built as one composite literal.
type playerRequest struct {
   VideoID string        `json:"videoId"`
   Context playerContext `json:"context"`
}

func newPlayerRequest(videoID string) *playerRequest {
   return &playerRequest{
      VideoID: videoID,
      Context: playerContext{
         Client: clientInfo{
            AndroidSdkVersion: 32,
            ClientName:        "WEB",
            ClientVersion:     "2.20231219.04.00",
            OsVersion:         "12",
         },
      },
   }
}

// playerResponse is the slice of the InnerTube reply we actually read. Fields
// stay raw strings exactly as InnerTube sends them, and reportViews does the
// converting. Only read, never constructed, so the nesting stays anonymous.
//
// Every field needs an explicit tag: v2 matches member names case-sensitively
// (v1's case-insensitive fallback is opt-in via `case:ignore`), so an untagged
// PublishDate would no longer match "publishDate" and would silently decode as
// the empty string.
type playerResponse struct {
   Microformat struct {
      PlayerMicroformatRenderer struct {
         PublishDate string `json:"publishDate"`
      } `json:"playerMicroformatRenderer"`
   } `json:"microformat"`
   VideoDetails struct {
      VideoID   string `json:"videoId"`
      ViewCount string `json:"viewCount"`
   } `json:"videoDetails"`
}

// fetchPlayer posts a /youtubei/v1/player request and decodes the reply.
func fetchPlayer(videoID string) (*playerResponse, error) {
   body, err := json.Marshal(newPlayerRequest(videoID))
   if err != nil {
      return nil, err
   }

   request, err := http.NewRequest(http.MethodPost,
      "https://www.youtube.com/youtubei/v1/player", bytes.NewReader(body))
   if err != nil {
      return nil, err
   }

   // The Android-flavoured user agent, together with the osVersion set in
   // newPlayerRequest, is deliberate: without it a paid video answers with
   // "This video can only be played on newer versions of Android or other
   // supported devices" instead of the correct "This video requires payment
   // to watch".
   request.Header.Set("User-Agent", "com.google.android.youtube/2.20231219.04.00")

   response, err := http.DefaultClient.Do(request)
   if err != nil {
      return nil, err
   }
   defer response.Body.Close()

   // v2 has no json.NewDecoder; UnmarshalRead replaces
   // json.NewDecoder(r).Decode(v). It reads to EOF, which also keeps the
   // connection reusable.
   decoded := &playerResponse{}
   if err := json.UnmarshalRead(response.Body, decoded); err != nil {
      return nil, fmt.Errorf("decode player response: %w", err)
   }
   return decoded, nil
}
