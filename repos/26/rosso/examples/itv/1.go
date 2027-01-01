package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/itv"
   "fmt"
   "log"
   "os"
)

func (c *config) do_address() error {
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

func (c *config) do_dash_id() error {
   var (
      manifest   maya.Manifest
      media_file itv.MediaFile
   )
   err := maya.CacheDecode(c, &manifest, &media_file)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: media_file.FetchKeyService,
   })
}

func (c *config) do_playlist() error {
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
