package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/stan"
   "fmt"
   "log"
   "os"
)

func (c *config) do_dash() error {
   var (
      manifest maya.Manifest
      media    stan.Media
   )
   err := maya.CacheRead(&manifest, &media)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: media.LicensePlayReady,
   })
}

func (c *config) do_program() error {
   var token stan.WebToken
   err := maya.CacheRead(&token)
   if err != nil {
      return err
   }

   var quality stan.Quality
   switch {
   case bool(c.uhd):
      quality = stan.QualityUhd
   case bool(c.hdr):
      quality = stan.QualityUhdHdr
   }

   session, err := token.FetchSession(quality)
   if err != nil {
      return err
   }
   media, err := session.FetchMedia(int(c.program_id), quality.String(), "playready")
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = media.BaseUrl(stan.BaseUrl[0])
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheWrite(&manifest, media)
}
