package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/crave"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "SL3000 EXPRESS LUCK TECHNOLOGY LIMITED LE-%2A"},
   {Username: "!"},
   {Password: "!"},
   {Profile: "69970efa73176d2b2e53a5a3"},
   {Address: "https://crave.ca/play/heated-rivalry/ill-believe-in-anything-s1e5-3233873"},
   {Dash: "hevc-ffa6v2-24p-primary-14400000"},
   {Do: "username password"},
   {Do: "profile"},
   {Do: "address"},
   {Do: "dash"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   PlayReady string
   Username  string
   Password  string
   Profile   string
   Address   string
   Dash      string
   Do        string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("crave write")
      log.Print("crave read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("crave.txt", configs)
   }
   err := maya.ConfigRead("crave.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "username password":
      return c.do_username_password()
   case "profile":
      return c.do_profile()
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   profile_token := &crave.ProfileToken{}
   err := maya.CacheRead(profile_token)
   if err != nil {
      return err
   }
   media, err := crave.ParseMedia(c.Address)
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
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(media)
   if err != nil {
      return err
   }
   return maya.CacheWrite(playback)
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   playback := &crave.Playback{}
   err = maya.CacheRead(playback)
   if err != nil {
      return err
   }
   profile_token := &crave.ProfileToken{}
   err = maya.CacheRead(profile_token)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm: maya.DrmPlayReady,
      License: func(body []byte) ([]byte, error) {
         return crave.AcquireLicense(body, profile_token, playback)
      },
      Device: c.PlayReady,
   })
}

func (c *config) do_profile() error {
   account_token := &crave.AccountToken{}
   err := maya.CacheRead(account_token)
   if err != nil {
      return err
   }
   profile_token, err := crave.SwitchProfile(account_token, c.Profile)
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
   return maya.CacheWrite(profile_token)
}

func (c *config) do_username_password() error {
   account_token, err := crave.PerformLogin(c.Username, c.Password)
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
   return maya.CacheWrite(account_token)
}
