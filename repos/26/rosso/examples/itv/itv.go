package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/itv"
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
   Widevine maya.FlagString
   address  maya.FlagString
   dash_id  maya.FlagString
   playlist maya.FlagString
   cache    maya.Cache
}

func (*client) Cache() string {
   return "/rosso/examples/itv/client"
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := maya.CacheDecode(c); err != nil {
      if !os.IsNotExist(err) {
         return err
      }
   }
   flags := maya.FlagSet{
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "address", Value: &c.address},
      {Name: "playlist", Value: &c.playlist},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.Widevine) {
      return maya.CacheEncode(c)
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.playlist != "" {
      return c.do_playlist()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "itv")
}

func (c *client) do_address() error {
   titles, err := itv.FetchTitles(
      itv.ParseLegacyId(string(c.address)),
   )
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

func (c *client) do_dash_id() error {
   var (
      manifest   maya.Manifest
      media_file itv.MediaFile
   )
   err := maya.CacheDecode(&manifest, &media_file)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: media_file.FetchKeyService,
   })
}

func (c *client) do_playlist() error {
   playlist, err := itv.FetchWidevine(string(c.playlist))
   if err != nil {
      return err
   }
   media_file, err := playlist.Get1080()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: media_file.Href}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, media_file)
}
