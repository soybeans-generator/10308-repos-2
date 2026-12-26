package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amazon"
   "fmt"
   "log"
   "os"
)

func (c *config) do_dash_id() error {
   var (
      actor_token amazon.ActorToken
      manifest    maya.Manifest
      metadata    amazon.PlaybackExperienceMetadata
   )
   err := maya.CacheDecode(&actor_token, c, &manifest, &metadata)
   if err != nil {
      return err
   }
   // Fetch the license from Amazon
   license := func(signedRequest []byte) ([]byte, error) {
      return amazon.GetPlayReadyLicense(
         &actor_token,
         &metadata,
         signedRequest,
         string(c.DeviceTypeId),
      )
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: license,
   })
}
