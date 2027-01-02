package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/draken"
   "log"
   "os"
   "path"
)

var configs = []config{
   {Address: "!"},
   {Dash: "!"},
   {Email: "!"},
   {Password: "!"},
   {Widevine: "L3 MIRC Electronics Ltd. ONIDA - Android TV"},
   {Do: "email password"},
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
   Address  string
   Dash     string
   Email    string
   Password string
   Widevine string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("draken write")
      log.Print("draken read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("draken.txt", configs)
   }
   err := maya.ConfigRead("draken.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   var login draken.Login
   err := maya.CacheRead(&login)
   if err != nil {
      return err
   }
   playable_id, err := draken.FetchPlayableId(path.Base(c.Address))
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
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(playback)
}
func (c *config) do_dash() error {
   var login draken.Login
   err := maya.CacheRead(&login)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   err = maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var playback draken.Playback
   err = maya.CacheRead(&playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm: maya.DrmWidevine,
      License: func(data []byte) ([]byte, error) {
         return playback.FetchWidevine(login.Token, data)
      },
      Device: c.Widevine,
   })
}

func (c *config) do_email_password() error {
   login, err := draken.FetchLogin(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(login)
}
