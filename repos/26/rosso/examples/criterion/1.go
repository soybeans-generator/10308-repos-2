package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/criterion"
   "fmt"
   "log"
   "os"
)

// do_token is step two: one POST with the cached device code, once the request
// has been approved.
func do_token() error {
   var code criterion.DeviceCode
   if err := maya.CacheDecode(&code); err != nil {
      return err
   }
   token, err := criterion.RequestToken(code.DeviceCode)
   if err != nil {
      return err
   }
   return maya.CacheWrite(token)
}

func (c *config) do_dash() error {
   var (
      source   criterion.Source
      manifest maya.Manifest
   )
   err := maya.CacheDecode(c, &source, &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: source.FetchWidevine,
   })
}

func (c *config) do_media() error {
   var token criterion.TokenSet
   if err := maya.CacheDecode(&token); err != nil {
      return err
   }
   next, err := criterion.RequestRefresh(token.RefreshToken)
   if err != nil {
      return fmt.Errorf("%w (run -device-code then -token)", err)
   }
   // Persist before the network calls: the refresh token rotates on every
   // exchange, so the old one is already spent by the time this returns.
   if err := maya.CacheWrite(next); err != nil {
      return err
   }
   session := criterion.Session{Token: next.AccessToken}
   playback, err := session.FetchPlayback(string(c.media_id))
   if err != nil {
      return err
   }
   for _, item := range playback.Playlist {
      log.Println(item.Title)
   }
   source, err := playback.GetDash()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: source.File}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheWrite(&manifest, source)
}
