package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rakuten"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Address: "!"},
   {AudioLanguage: "!"},
   {Dash: "!"},
   {Do: "address"},
   {Do: "audio language"},
   {Do: "dash"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   PlayReady     string
   Address       string
   AudioLanguage string
   Dash          string
   Do            string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("rakuten write")
      log.Print("rakuten read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("rakuten.txt", configs)
   }
   err := maya.ConfigRead("rakuten.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "address":
      return c.do_address()
   case "audio language":
      return c.do_audio_language()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   address, err := rakuten.ParseAddress(c.Address)
   if err != nil {
      return err
   }
   start, err := rakuten.FetchStart(address.MarketCode)
   if err != nil {
      return err
   }
   movie, err := rakuten.FetchMovie(
      address.ContentId, start.Profile.Classification, start.Market,
   )
   if err != nil {
      return err
   }
   fmt.Println(movie)
   err = maya.CacheWrite(address)
   if err != nil {
      return err
   }
   return maya.CacheWrite(start)
}

func (c *config) do_audio_language() error {
   var address rakuten.Address
   err := maya.CacheRead(&address)
   if err != nil {
      return err
   }
   var start rakuten.Start
   err = maya.CacheRead(&start)
   if err != nil {
      return err
   }
   stream_info, err := rakuten.FetchMovieStreaming(
      address.ContentId, start.Profile.Classification, c.AudioLanguage,
   )
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream_info.Url}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(stream_info)
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var stream_info rakuten.StreamInfo
   err = maya.CacheRead(&stream_info)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmPlayReady,
      License: stream_info.FetchLicense,
      Device:  c.PlayReady,
   })
}
