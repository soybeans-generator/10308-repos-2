package molotov

import "testing"

var tests = []struct {
   url     string
   due_now string
}{
   {
      url:     "https://app.molotov.tv/p/watch?id=VOD_60422&type=vod",
      due_now: "Free",
   },
   {
      url:     "https://molotov.tv/deeplink?channel_id=374&id=233268&type=program",
      due_now: "0,99€",
   },
   {
      url:     "https://app.molotov.tv/p/program-details/program/VOD_314017",
      due_now: "12,99€",
   },
}

func Test(t *testing.T) {
   t.Log(tests)
}
