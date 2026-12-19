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
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   settings       maya.FlagBool
   PlayReady      maya.FlagString
   address        maya.FlagString
   season_id      maya.FlagString
   audio_language maya.FlagString
   episode_id     maya.FlagString
   dash_id        maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/rakuten/client"
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "address", Value: &c.address},
      {Name: "season-id", Value: &c.season_id},
      {Name: "audio-language", Value: &c.audio_language},
      {Name: "episode-id", Value: &c.episode_id, Needs: []string{"audio-language"}},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case flags.IsSet(&c.PlayReady):
      return maya.CacheEncode(c)
   case c.address != "":
      return c.do_address()
   case c.season_id != "":
      return c.do_season_id()
   case c.audio_language != "":
      return c.do_audio_language()
   case c.dash_id != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "rakuten")
}

func (c *client) do_address() error {
   address, err := rakuten.ParseAddress(string(c.address))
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

func (c *client) do_audio_language() error {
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
         address.ContentId, start.Profile.Classification, string(c.audio_language),
      )
   case address.IsTvShow():
      stream_info, err = rakuten.FetchEpisodeStreaming(
         string(c.episode_id), start.Profile.Classification, string(c.audio_language),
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

func (c *client) do_dash_id() error {
   var (
      manifest    maya.Manifest
      stream_info rakuten.StreamInfo
   )
   err := maya.CacheDecode(&manifest, &stream_info)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: stream_info.FetchLicense,
   })
}

func (c *client) do_season_id() error {
   var start rakuten.Start
   err := maya.CacheDecode(&start)
   if err != nil {
      return err
   }
   season, err := rakuten.FetchSeason(
      string(c.season_id), start.Profile.Classification, start.Market,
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
