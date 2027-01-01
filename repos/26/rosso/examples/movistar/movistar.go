package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/movistar"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Email: "!"},
   {Password: "!"},
   {Content: 1},
   {Dash: "!"},
   {Do: "email password"},
   {Do: "content"},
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
   Widevine string
   Email    string
   Password string
   Content  int64
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("movistar write")
      log.Print("movistar read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("movistar.txt", configs)
   }
   err := maya.ConfigRead("movistar.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "content":
      return c.do_content()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_content() error {
   account := &movistar.Account{}
   err := maya.CacheRead(account)
   if err != nil {
      return err
   }
   login := &movistar.LoginResult{}
   err = maya.CacheRead(login)
   if err != nil {
      return err
   }
   track, err := movistar.Details(c.Content)
   if err != nil {
      return err
   }
   tcdn, err := movistar.CdnToken(account, login)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{
      Url: track.Manifest, Headers: map[string]string{"x-tcdn-token": tcdn},
   }
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(track)
}

func (c *config) do_dash() error {
   login := &movistar.LoginResult{}
   err := maya.CacheRead(login)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   err = maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   track := &movistar.Track{}
   err = maya.CacheRead(track)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:    maya.DrmWidevine,
      Device: c.Widevine,
      License: func(body []byte) ([]byte, error) {
         auth, err := movistar.ContentToken(login, track)
         if err != nil {
            return nil, err
         }
         return movistar.License(auth, body)
      },
   })
}

func (c *config) do_email_password() error {
   grant, err := movistar.Login(c.Email, c.Password)
   if err != nil {
      return err
   }
   account, err := movistar.AccountInfo(grant)
   if err != nil {
      return err
   }
   device, err := movistar.RegisterDevice(grant)
   if err != nil {
      return err
   }
   login, err := movistar.InitData(grant, device)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(account)
   if err != nil {
      return err
   }
   return maya.CacheWrite(login)
}
