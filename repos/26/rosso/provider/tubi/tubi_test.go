package tubi

import "testing"

var tests = []struct {
   url        string
   drm        bool
   resolution string
}{
   {
      url:        "https://tubitv.com/movies/714654",
      resolution: "1080p",
      drm:        true,
   },
   {
      url:        "https://tubitv.com/movies/611324",
      resolution: "720p",
      drm:        false,
   },
   {
      url:        "https://tubitv.com/tv-shows/200203258",
      resolution: "720p",
      drm:        false,
   },
}

func Test(t *testing.T) {
   t.Log(tests)
}
