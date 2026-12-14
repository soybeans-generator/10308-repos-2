package maya // hls.go

import (
   "cmp"
   "errors"
   "fmt"
   "net/url"
   "path"
   "slices"
   "strconv"

   "41.neocities.org/luna/hls"
)

// downloadHls downloads streamId from an HLS master playlist, sending headers
// with every request it makes.
func downloadHls(playlist *hls.MasterPlaylist, streamId int, headers map[string]string, fetchKey keyFetcher) error {
   mediaUrl, err := hlsStreamUrl(playlist, streamId)
   if err != nil {
      return err
   }
   data, effective, err := fetchData(mediaUrl, headers, true)
   if err != nil {
      return err
   }
   // Decode against the URL that actually served the playlist: after a
   // redirect, its relative segment URIs point elsewhere.
   media, err := hls.DecodeMedia(string(data), effective)
   if err != nil {
      return err
   }

   info, err := detectHlsType(media)
   if err != nil {
      return err
   }

   job := &downloadJob{
      outputFileNameBase: strconv.Itoa(streamId),
      info:               info,
      fetchKey:           fetchKey,
   }

   // Byte-range HLS names one resource for every segment, so the whole stream
   // is a single request, the same way DASH SegmentBase is.
   if single := singleHlsSource(media); single != nil && info.IsFmp4 {
      job.single = &segment{url: single, headers: headers}
      job.fetchInit = func() ([]byte, error) {
         return fetchHlsInit(media, headers)
      }
      return orchestrateDownload(job)
   }

   segments := make([]segment, len(media.Segments))
   for i, entry := range media.Segments {
      segments[i] = segment{url: entry.Uri, headers: headers}
   }

   var initData []byte
   if info.IsFmp4 && media.Map != nil {
      initData, err = fetchHlsInit(media, headers)
      if err != nil {
         return fmt.Errorf("fetch HLS initialization segment: %w", err)
      }
   }

   job.initSegmentData = initData
   job.allRequests = segments
   return orchestrateDownload(job)
}

// fetchHlsInit fetches the initialization segment when it is its own resource.
// A map at the segment URL is already part of the stream, so there is nothing
// separate to fetch.
func fetchHlsInit(media *hls.MediaPlaylist, headers map[string]string) ([]byte, error) {
   if media.Map == nil || len(media.Segments) == 0 {
      return nil, nil
   }
   if media.Map.String() == media.Segments[0].Uri.String() {
      return nil, nil
   }
   data, _, err := fetchData(media.Map, headers, true)
   return data, err
}

// hlsStreamUrl returns the URI of the variant or rendition with streamId.
func hlsStreamUrl(playlist *hls.MasterPlaylist, streamId int) (*url.URL, error) {
   for _, variant := range playlist.StreamInfs {
      if variant.Id == streamId {
         return variant.Uri, nil
      }
   }
   for _, rendition := range playlist.Medias {
      if rendition.Id == streamId {
         return rendition.Uri, nil
      }
   }
   return nil, fmt.Errorf("stream with ID not found: %d", streamId)
}

// listStreamsHls prints the renditions, then the variants by bandwidth.
// Renditions carry no BANDWIDTH attribute, so only the variants are sorted.
func listStreamsHls(playlist *hls.MasterPlaylist) error {
   slices.SortFunc(playlist.StreamInfs, func(a, b *hls.StreamInf) int {
      return cmp.Compare(a.Bandwidth, b.Bandwidth)
   })

   streams := make([]any, 0, len(playlist.Medias)+len(playlist.StreamInfs))
   for _, rendition := range playlist.Medias {
      streams = append(streams, rendition)
   }
   for _, variant := range playlist.StreamInfs {
      streams = append(streams, variant)
   }
   printStreams(streams)
   return nil
}

// singleHlsSource returns the one URL every segment shares, or nil when they
// are separate resources. A map elsewhere means the stream is not
// self-contained, so it does not qualify.
func singleHlsSource(media *hls.MediaPlaylist) *url.URL {
   if len(media.Segments) == 0 {
      return nil
   }
   first := media.Segments[0].Uri
   if first == nil {
      return nil
   }
   if media.Map != nil && media.Map.String() != first.String() {
      return nil
   }
   for _, segment := range media.Segments[1:] {
      if segment.Uri == nil || segment.Uri.String() != first.String() {
         return nil
      }
   }
   return first
}

// detectHlsType derives the extension and container type from the first
// segment URL.
func detectHlsType(media *hls.MediaPlaylist) (*typeInfo, error) {
   if len(media.Segments) == 0 {
      return nil, errors.New("empty media playlist")
   }
   firstUrl := media.Segments[0].Uri
   extension := path.Ext(firstUrl.Path)
   if extension == "" {
      return nil, fmt.Errorf("no file extension found in segment URL: %s", firstUrl)
   }
   if extension == ".mp4a" {
      extension = ".m4a"
   }
   isFmp4 := media.Map != nil || extension == ".mp4" || extension == ".m4s" || extension == ".m4a"
   return &typeInfo{Extension: extension, IsFmp4: isFmp4}, nil
}
