package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/crave"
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
   PlayReady maya.FlagString
   address   maya.FlagString
   cache     maya.Cache
   dash_id   maya.FlagString
   password  maya.FlagString
   profile   maya.FlagString
   username  maya.FlagString
}

func (*client) Cache() string {
   return "/rosso/examples/crave/client"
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
      {Name: "username", Value: &c.username, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"username"}},
      {Name: "profile-id", Value: &c.profile},
      {Name: "address", Value: &c.address},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.PlayReady) {
      return maya.CacheEncode(c)
   }
   if c.username != "" {
      if c.password != "" {
         return c.do_username_password()
      }
   }
   if c.profile != "" {
      return c.do_profile()
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "crave")
}

func (c *client) do_address() error {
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

func (c *client) do_dash_id() error {
   var (
      manifest      maya.Manifest
      playback      crave.Playback
      profile_token crave.ProfileToken
   )
   err := maya.CacheDecode(&manifest, &playback, &profile_token)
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

func (c *client) do_profile() error {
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

func (c *client) do_username_password() error {
   account_token, err := crave.PerformLogin(
      string(c.username), string(c.password),
   )
   if err != nil {
      return err
   }
   profiles, err := crave.GetProfiles(account_token)
   if err != nil {
      return err
   }
   for i, profile := range profiles {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&profile)
   }
   return maya.CacheEncode(account_token)
}
