package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rakuten"
   "fmt"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(settings).do()
   if err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings  maya.FlagBool
   PlayReady maya.FlagString
   address   maya.FlagString
   audio     maya.FlagString
   dash_id   maya.FlagString
   episode   maya.FlagString
   season    maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/rakuten/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "playReady-folder", Value: &s.PlayReady},
      {Name: "address", Value: &s.address},
      {Name: "season-id", Value: &s.season},
      {Name: "audio-language", Value: &s.audio},
      {Name: "episode-id", Value: &s.episode, Needs: []string{"audio-language"}},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(s.settings):
      return maya.CachePrint(s)
   case flags.IsSet(&s.PlayReady):
      return maya.CacheEncode(s)
   case s.address != "":
      return s.do_address()
   case s.season != "":
      return s.do_season()
   case s.audio != "":
      return s.do_audio()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "rakuten")
}

func (s *settings) do_address() error {
   address, err := rakuten.ParseAddress(string(s.address))
   if err != nil {
      return err
   }
   start, err := rakuten.FetchStart(address.MarketCode)
   if err != nil {
      return err
   }
   switch {
   case address.IsMovie():
      movie, err := rakuten.FetchMovie(
         address.ContentId, start.Profile.Classification, start.Market,
      )
      if err != nil {
         return err
      }
      fmt.Println(movie)
   case address.IsTvShow():
      show, err := rakuten.FetchTvShow(
         address.ContentId, start.Profile.Classification, start.Market,
      )
      if err != nil {
         return err
      }
      fmt.Println(show)
   }
   return maya.CacheEncode(address, start)
}

func (s *settings) do_audio() error {
   var (
      address     rakuten.Address
      start       rakuten.Start
      stream_info *rakuten.StreamInfo
   )
   err := maya.CacheDecode(&address, &start)
   if err != nil {
      return err
   }
   switch {
   case address.IsMovie():
      stream_info, err = rakuten.FetchMovieStreaming(
         address.ContentId, start.Profile.Classification, string(s.audio),
      )
   case address.IsTvShow():
      stream_info, err = rakuten.FetchEpisodeStreaming(
         string(s.episode), start.Profile.Classification, string(s.audio),
      )
   }
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream_info.Url}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, stream_info)
}

func (s *settings) do_dash_id() error {
   var (
      manifest    maya.Manifest
      stream_info rakuten.StreamInfo
   )
   err := maya.CacheDecode(&manifest, &stream_info)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: stream_info.FetchLicense,
   })
}

func (s *settings) do_season() error {
   var start rakuten.Start
   err := maya.CacheDecode(&start)
   if err != nil {
      return err
   }
   season, err := rakuten.FetchSeason(
      string(s.season), start.Profile.Classification, start.Market,
   )
   if err != nil {
      return err
   }
   for i, episode := range season.Episodes {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&episode)
   }
   return nil
}
