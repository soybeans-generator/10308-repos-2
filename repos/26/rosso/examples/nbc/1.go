package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/nbc"
   "log"
   "os"
)

func do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead("maya.Manifest.json", &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(config.Get("dash"), &maya.Options{
      Device:  config.Get("widevine"),
      Drm:     maya.DrmWidevine,
      License: nbc.FetchWidevine,
   })
}
