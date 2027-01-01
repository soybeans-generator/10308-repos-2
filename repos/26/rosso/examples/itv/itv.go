package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/itv"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Address: "!"},
   {Playlist: "!"},
   {Dash: "!"},
   {Do: "address"},
   {Do: "playlist"},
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
   Widevine string
   Address  string
   Playlist string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("itv write")
      log.Print("itv read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("itv.txt", configs)
   }
   err := maya.ConfigRead("itv.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "address":
      return c.do_address()
   case "playlist":
      return c.do_playlist()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   titles, err := itv.FetchTitles(itv.ParseLegacyId(c.Address))
   if err != nil {
      return err
   }
   for i, title := range titles {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&title)
   }
   return nil
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var media_file itv.MediaFile
   err = maya.CacheRead(&media_file)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: media_file.FetchKeyService,
      Device:  c.Widevine,
   })
}

func (c *config) do_playlist() error {
   playlist, err := itv.FetchWidevine(c.Playlist)
   if err != nil {
      return err
   }
   media_file, err := playlist.Get1080()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: media_file.Href}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(media_file)
}
