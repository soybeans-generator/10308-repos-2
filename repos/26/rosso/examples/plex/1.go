package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/plex"
   "log"
   "os"
)

func (c *config) do_address() error {
   path, err := plex.ParsePath(string(c.address))
   if err != nil {
      return err
   }
   user, err := plex.CreateUser()
   if err != nil {
      return err
   }
   match, err := plex.GetMetadataMatches(path, user)
   if err != nil {
      return err
   }
   vod_metadata, err := plex.GetVodMetadata(&match.Metadata[0], user)
   if err != nil {
      return err
   }
   media, err := vod_metadata.GetDash()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: media.GetManifest(user)}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, media, user)
}

func (c *config) do_dash_id() error {
   var (
      manifest maya.Manifest
      media    plex.Media
      user     plex.User
   )
   err := maya.CacheDecode(&manifest, &media, &user)
   if err != nil {
      return err
   }
   license := func(body []byte) ([]byte, error) {
      return plex.AcquireWidevineLicense(&media, &user, body)
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: license,
   })
}
