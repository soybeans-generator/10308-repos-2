package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/disney"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Email: "!"},
   {Passcode: "!"},
   {Profile: "!"},
   {PlayReady: "SL3000 SQY SMART+TV"},
   {Address: "https://disneyplus.com/browse/entity-e7487044-477c-4a57-ae45-afc689f2a346"},
   {Media: "051f0a5e-6ce3-4eb6-b3a0-1c372556fa51"},
   {Hls: 118},
   {Do: "email"},
   {Do: "passcode"},
   {Do: "profile"},
   {Do: "address"},
   {Do: "media"},
   {Do: "hls"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Address   string
   Do        string
   Email     string
   Hls       int64
   Media     string
   Passcode  string
   PlayReady string
   Profile   string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("disney write")
      log.Print("disney read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("disney.txt", configs)
   }
   err := maya.ConfigRead("disney.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email":
      return c.do_email()
   case "passcode":
      return c.do_passcode()
   case "profile":
      return c.do_profile()
   case "address":
      return c.do_address()
   case "media":
      return c.do_media()
   case "hls":
      return c.do_hls()
   }
   return nil
}

func (c *config) do_address() error {
   var token disney.Token
   err := maya.CacheRead(&token)
   if err != nil {
      return err
   }
   entity_id, err := disney.GetEntityId(c.Address)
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
   request_otp, err := token.RequestOtp(c.Email)
   if err != nil {
      return err
   }
   fmt.Println(request_otp)
   return maya.CacheWrite(token)
}
func (c *config) do_hls() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var token disney.Token
   err = maya.CacheRead(&token)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(c.Hls, &maya.Options{
      Drm:     maya.DrmPlayReady,
      License: token.FetchPlayReady,
      Device:  c.PlayReady,
   })
}

func (c *config) do_media() error {
   var token disney.Token
   err := maya.CacheRead(&token)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = token.FetchStream(c.Media)
   if err != nil {
      return err
   }
   err = manifest.HlsList()
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}

func (c *config) do_passcode() error {
   var token disney.Token
   err := maya.CacheRead(&token)
   if err != nil {
      return err
   }
   otp, err := token.AuthenticateWithOtp(c.Email, c.Passcode)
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
   return maya.CacheWrite(&token)
}

func (c *config) do_profile() error {
   var token disney.Token
   err := maya.CacheRead(&token)
   if err != nil {
      return err
   }
   err = token.SwitchProfile(c.Profile)
   if err != nil {
      return err
   }
   return maya.CacheWrite(&token)
}
