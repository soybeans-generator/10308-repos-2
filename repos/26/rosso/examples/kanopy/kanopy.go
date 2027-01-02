package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/kanopy"
   "log"
   "net/http"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Email: "!"},
   {Password: "!"},
   {Address: "!"},
   {Dash: "!"},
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
   Widevine string
   Email    string
   Password string
   Address  string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("kanopy write")
      log.Print("kanopy read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("kanopy.txt", configs)
   }
   err := maya.ConfigRead("kanopy.txt", c)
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
   login := &kanopy.Login{}
   err := maya.CacheRead(login)
   if err != nil {
      return err
   }
   video, err := kanopy.ParseVideo(c.Address)
   if err != nil {
      return err
   }
   if video.VideoId == 0 {
      video, err = kanopy.GetVideo(login, video.Alias)
      if err != nil {
         return err
      }
   }
   memberships, err := kanopy.GetMemberships(login)
   if err != nil {
      return err
   }
   membership := &memberships[0]
   play, err := kanopy.CreatePlay(login, membership, video) // PLAY IS POISONED
   if err != nil {
      return err
   }
   manifest, err := play.GetDash()
   if err != nil {
      return err
   }
   maya_manifest := maya.Manifest{Url: manifest.Url}
   err = maya_manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(membership)
   if err != nil {
      return err
   }
   return maya.CacheWrite(video)
}

func (c *config) do_dash() error {
   login := &kanopy.Login{}
   err := maya.CacheRead(login)
   if err != nil {
      return err
   }
   membership := &kanopy.Membership{}
   err = maya.CacheRead(membership)
   if err != nil {
      return err
   }
   video := &kanopy.Video{}
   err = maya.CacheRead(video)
   if err != nil {
      return err
   }
   play, err := kanopy.CreatePlay(login, membership, video) // PLAY IS POISONED
   if err != nil {
      return err
   }
   manifest, err := play.GetDash() // MANIFEST IS POISONED
   if err != nil {
      return err
   }
   maya_manifest := maya.Manifest{Url: manifest.Url}
   err = maya_manifest.Fetch()
   if err != nil {
      return err
   }
   http.DefaultTransport = &kanopy.Transport{Base: http.DefaultTransport}
   return maya_manifest.DashDownload(c.Dash, &maya.Options{
      Drm: maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         return kanopy.CreateLicense(login, manifest, body)
      },
      Device: c.Widevine,
   })
}

func (c *config) do_email_password() error {
   login, err := kanopy.LoginUser(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(login)
}
