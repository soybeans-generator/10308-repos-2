package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amc"
   "errors"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   dash_id  maya.FlagString
   email    maya.FlagString
   movie    maya.FlagInt
   password maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/amc/client"
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "email", Value: &c.email, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"email"}},
      {Name: "movie", Value: &c.movie},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case flags.IsSet(&c.Widevine):
      return maya.CacheEncode(c)
   case c.email != "":
      return c.do_email_password()
   case c.movie >= 1:
      return c.do_movie()
   case c.dash_id != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "amc")
}

func (c *client) do_dash_id() error {
   var (
      manifest maya.Manifest
      stream   amc.Stream
   )
   if err := maya.CacheDecode(c, &manifest, &stream); err != nil {
      return err
   }
   if stream.DRM == nil {
      return errors.New("stream has no DRM block")
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device: string(c.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         return amc.License(stream.DRM.URL, stream.DRM.Authorization(), body)
      },
   })
}

func (c *client) do_email_password() error {
   auth_data, err := amc.Login(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(auth_data)
}

func (c *client) do_movie() error {
   var auth_data amc.AuthData
   if err := maya.CacheDecode(&auth_data); err != nil {
      return err
   }
   if auth_data.Expired() {
      return errors.New("session expired, run again with --email and --password")
   }
   vod, err := amc.GetVod(&auth_data, int(c.movie))
   if err != nil {
      return err
   }
   stream, err := amc.GetStream(&auth_data, vod.PlayerURLCallback)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream.URL}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, stream)
}
