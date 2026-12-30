package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/draken"
   "log"
   "os"
   "path"
)

func (c *config) do_address() error {
   var login draken.Login
   if err := maya.CacheDecode(&login); err != nil {
      return err
   }
   playable_id, err := draken.FetchPlayableId(
      path.Base(string(c.address)),
   )
   if err != nil {
      return err
   }
   entitlement, err := draken.FetchEntitlement(login.Token, playable_id)
   if err != nil {
      return err
   }
   playback, err := draken.FetchPlayback(login.Token, playable_id, entitlement.Token)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playback.Playlist}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheWrite(&manifest, playback)
}

func (c *config) do_dash() error {
   var (
      login    draken.Login
      manifest maya.Manifest
      playback draken.Playback
   )
   if err := maya.CacheDecode(c, &login, &manifest, &playback); err != nil {
      return err
   }
   license := func(data []byte) ([]byte, error) {
      return playback.FetchWidevine(login.Token, data)
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: license,
   })
}
