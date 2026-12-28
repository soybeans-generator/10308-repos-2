package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/crave"
   "fmt"
   "log"
   "os"
)

func (c *config) do_address() error {
   profile_token := &crave.ProfileToken{}
   err := maya.CacheDecode(profile_token)
   if err != nil {
      return err
   }
   media, err := crave.ParseMedia(string(c.address))
   if err != nil {
      return err
   }
   if media.FirstContent.Id == 0 {
      media, err = crave.GetMedia(media.Id)
      if err != nil {
         return err
      }
   }
   playback, err := crave.GetPlayback(profile_token, media)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = crave.GetStream(profile_token, playback)
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, media, playback)
}

func (c *config) do_dash_id() error {
   var (
      manifest      maya.Manifest
      playback      crave.Playback
      profile_token crave.ProfileToken
   )
   err := maya.CacheDecode(c, &manifest, &playback, &profile_token)
   if err != nil {
      return err
   }
   license := func(body []byte) ([]byte, error) {
      return crave.AcquireLicense(body, &profile_token, &playback)
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: license,
   })
}

func (c *config) do_profile() error {
   account_token := &crave.AccountToken{}
   err := maya.CacheDecode(account_token)
   if err != nil {
      return err
   }
   profile_token, err := crave.SwitchProfile(account_token, string(c.profile))
   if err != nil {
      return err
   }
   subs, err := crave.GetSubscriptions(profile_token)
   if err != nil {
      return err
   }
   for i, sub := range subs {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&sub)
   }
   return maya.CacheEncode(profile_token)
}
