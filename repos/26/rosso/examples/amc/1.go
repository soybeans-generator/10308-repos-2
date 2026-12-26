package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amc"
   "errors"
   "log"
   "os"
)

func (c *config) do_movie() error {
   var auth_data amc.AuthData
   err := maya.CacheRead(&auth_data)
   if err != nil {
      return err
   }
   if auth_data.Expired() {
      return errors.New("session expired, run again with --email and --password")
   }

   vod, err := amc.GetVod(&auth_data, int(c.movie))
   if err != nil {
      return err
   }
   stream, err := amc.GetStream(&auth_data, vod.PlayerURLCallback)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream.URL}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, stream)
}

func (c *config) do_dash() error {
   var (
      manifest maya.Manifest
      stream   amc.Stream
   )
   if err := maya.CacheDecode(c, &manifest, &stream); err != nil {
      return err
   }
   if stream.DRM == nil {
      return errors.New("stream has no DRM block")
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device: string(c.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         return amc.License(stream.DRM.URL, stream.DRM.Authorization(), body)
      },
   })
}
