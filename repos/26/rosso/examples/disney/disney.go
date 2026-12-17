package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/disney"
   "fmt"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   cache     maya.Cache
   Email     maya.FlagString
   PlayReady maya.FlagString
   address   maya.FlagString
   hls_id    maya.FlagInt
   media     maya.FlagString
   passcode  maya.FlagString
   profile   maya.FlagString
   refresh   maya.FlagBool
   season    maya.FlagString
}

func (*client) Cache() string {
   return "/rosso/examples/disney/client"
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := maya.CacheDecode(c); err != nil {
      if !os.IsNotExist(err) {
         return err
      }
   }
   flags := maya.FlagSet{
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "email", Value: &c.Email},
      {Name: "passcode", Value: &c.passcode},
      {Name: "profile-id", Value: &c.profile},
      {Name: "refresh", Value: &c.refresh},
      {Name: "address", Value: &c.address},
      {Name: "season-id", Value: &c.season},
      {Name: "media-id", Value: &c.media},
      {Name: "hls-id", Value: &c.hls_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.PlayReady) {
      return maya.CacheEncode(c)
   }
   if flags.IsSet(&c.Email) {
      return c.do_email()
   }
   if c.passcode != "" {
      return c.do_passcode()
   }
   if c.profile != "" {
      return c.do_profile()
   }
   if bool(c.refresh) {
      return c.do_refresh()
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.season != "" {
      return c.do_season()
   }
   if c.media != "" {
      return c.do_media()
   }
   if c.hls_id >= 1 {
      return c.do_hls_id()
   }
   return flags.Usage(os.Stderr, "disney")
}

func (c *client) do_address() error {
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

func (c *client) do_email() error {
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

func (c *client) do_hls_id() error {
   var (
      manifest maya.Manifest
      token    disney.Token
   )
   err := maya.CacheDecode(&manifest, &token)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(c.hls_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: token.FetchPlayReady,
   })
}

func (c *client) do_media() error {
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

func (c *client) do_passcode() error {
   var token disney.Token
   err := maya.CacheDecode(&token)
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

func (c *client) do_profile() error {
   var token disney.Token
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }
   err = token.SwitchProfile(string(c.profile))
   if err != nil {
      return err
   }
   return maya.CacheEncode(&token)
}

func (c *client) do_refresh() error {
   var token disney.Token
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }
   err = token.Refresh()
   if err != nil {
      return err
   }
   return maya.CacheEncode(&token)
}

func (c *client) do_season() error {
   var token disney.Token
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }
   season, err := token.FetchSeason(string(c.season))
   if err != nil {
      return err
   }
   fmt.Println(season)
   return nil
}
