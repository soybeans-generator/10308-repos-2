package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/kanopy"
   "log"
   "net/http"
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
   Widevine maya.FlagString
   address  maya.FlagString
   cache    maya.Cache
   dash_id  maya.FlagString
   email    maya.FlagString
   password maya.FlagString
}

func (*client) Cache() string {
   return "/rosso/examples/kanopy/client"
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
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "email", Value: &c.email, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"email"}},
      {Name: "address", Value: &c.address},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.Widevine) {
      return maya.CacheEncode(c)
   }
   if c.email != "" {
      if c.password != "" {
         return c.do_email_password()
      }
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "kanopy")
}

func (c *client) do_address() error {
   login := &kanopy.Login{}
   err := maya.CacheDecode(login)
   if err != nil {
      return err
   }
   video, err := kanopy.ParseVideo(string(c.address))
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
   if err = maya_manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(membership, video)
}

func (c *client) do_dash_id() error {
   login := &kanopy.Login{}
   membership := &kanopy.Membership{}
   video := &kanopy.Video{}
   err := maya.CacheDecode(login, membership, video)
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
   if err = maya_manifest.Fetch(); err != nil {
      return err
   }
   http.DefaultTransport = &kanopy.Transport{Base: http.DefaultTransport}
   return maya_manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device: string(c.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         return kanopy.CreateLicense(login, manifest, body)
      },
   })
}

func (c *client) do_email_password() error {
   login, err := kanopy.LoginUser(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(login)
}
