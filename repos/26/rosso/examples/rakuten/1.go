package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rakuten"
   "fmt"
   "log"
   "os"
)

func (c *config) do_address() error {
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

func (c *config) do_audio_language() error {
   var (
      address     rakuten.Address
      start       rakuten.Start
      stream_info *rakuten.StreamInfo
   )
   err := maya.CacheDecode(&address, &start)
   if err != nil {
      return err
   }
   stream_info, err = rakuten.FetchMovieStreaming(
      address.ContentId, start.Profile.Classification, string(c.audio_language),
   )
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream_info.Url}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, stream_info)
}

func (c *config) do_dash_id() error {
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
