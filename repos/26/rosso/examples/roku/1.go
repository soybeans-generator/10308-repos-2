package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/roku"
   "fmt"
   "log"
   "os"
)

func (c *config) do_account_activation() error {
   account_token, err := roku.GetAccountToken(nil)
   if err != nil {
      return err
   }
   account_activation, err := roku.CreateAccountActivation(account_token)
   if err != nil {
      return err
   }
   fmt.Println(account_activation)
   return maya.CacheEncode(account_activation, account_token)
}

func (c *config) do_activation_status() error {
   account_activation := &roku.AccountActivation{}
   account_token := &roku.AccountToken{}
   err := maya.CacheDecode(account_activation, account_token)
   if err != nil {
      return err
   }
   activation_status, err := roku.GetActivationStatus(
      account_token, account_activation,
   )
   if err != nil {
      return err
   }
   return maya.CacheEncode(activation_status)
}

func (c *config) do_dash() error {
   var (
      manifest maya.Manifest
      playback roku.Playback
   )
   err := maya.CacheDecode(&manifest, &playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: playback.LicenseWidevine,
   })
}

func (c *config) do_roku_id() error {
   var status *roku.ActivationStatus
   if c.use_account {
      status = &roku.ActivationStatus{}
      err := maya.CacheDecode(status)
      if err != nil {
         return err
      }
   }
   account_token, err := roku.GetAccountToken(status)
   if err != nil {
      return err
   }
   playback, err := roku.GetPlayback(account_token, string(c.roku_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playback.Url}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(account_token, &manifest, playback)
}
