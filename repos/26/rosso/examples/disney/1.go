package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/disney"
   "fmt"
   "log"
   "os"
)

func (c *config) do_address() error {
   var token disney.Token
   if err := maya.CacheDecode(&token); err != nil {
      return err
   }
   entity_id, err := disney.GetEntityId(string(c.address))
   if err != nil {
      return err
   }
   page, err := token.FetchPage(entity_id)
   if err != nil {
      return err
   }
   fmt.Println(page)
   return nil
}

func (c *config) do_email() error {
   token, err := disney.RegisterDevice()
   if err != nil {
      return err
   }
   request_otp, err := token.RequestOtp(string(c.Email))
   if err != nil {
      return err
   }
   fmt.Println(request_otp)
   return maya.CacheEncode(c, token)
}

func (c *config) do_hls() error {
   var (
      manifest maya.Manifest
      token    disney.Token
   )
   err := maya.CacheDecode(c, &manifest, &token)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(c.hls_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: token.FetchPlayReady,
   })
}

func (c *config) do_media() error {
   var token disney.Token
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = token.FetchStream(string(c.media))
   if err != nil {
      return err
   }
   if err = manifest.HlsList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (c *config) do_passcode() error {
   var token disney.Token
   err := maya.CacheDecode(c, &token)
   if err != nil {
      return err
   }
   otp, err := token.AuthenticateWithOtp(string(c.Email), string(c.passcode))
   if err != nil {
      return err
   }
   login, err := token.LoginWithActionGrant(otp.ActionGrant)
   if err != nil {
      return err
   }
   for i, profile := range login.Account.Profiles {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&profile)
   }
   return maya.CacheEncode(&token)
}

func (c *config) do_profile() error {
   var token disney.Token
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }
   err = token.SwitchProfile(string(c.profile_id))
   if err != nil {
      return err
   }
   return maya.CacheEncode(&token)
}
