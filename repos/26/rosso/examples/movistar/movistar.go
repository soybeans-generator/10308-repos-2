package main

import (
   "log"
   "os"

   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/movistar"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   Widevine maya.FlagString
   cache    maya.Cache
   content  maya.FlagInt
   dashID   maya.FlagString
   email    maya.FlagString
   password maya.FlagString
}

func (*client) Cache() string {
   return "/rosso/examples/movistar/client"
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := maya.CacheDecode(c); err != nil && !os.IsNotExist(err) {
      return err
   }
   flags := maya.FlagSet{
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "email", Value: &c.email, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"email"}},
      {Name: "content", Value: &c.content},
      {Name: "dash-id", Value: &c.dashID},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case flags.IsSet(&c.Widevine):
      return maya.CacheEncode(c)
   case c.email != "":
      return c.do_email_password()
   case c.content != 0:
      return c.do_content()
   case c.dashID != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "movistar")
}

func (c *client) do_content() error {
   var (
      a movistar.Account
      l movistar.LoginResult
   )
   if err := maya.CacheDecode(&a, &l); err != nil {
      return err
   }
   t, err := movistar.Details(int(c.content))
   if err != nil {
      return err
   }
   tcdn, err := movistar.CdnToken(&a, &l)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{
      Url: t.Manifest, Headers: map[string]string{"x-tcdn-token": tcdn},
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, t)
}

func (c *client) do_dash_id() error {
   var (
      l        movistar.LoginResult
      manifest maya.Manifest
      t        movistar.Track
   )
   if err := maya.CacheDecode(&l, &manifest, &t); err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dashID), &maya.Options{
      Device: string(c.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         auth, err := movistar.ContentToken(&l, &t)
         if err != nil {
            return nil, err
         }
         return movistar.License(auth, body)
      },
   })
}

func (c *client) do_email_password() error {
   g, err := movistar.Login(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   a, err := movistar.AccountInfo(g)
   if err != nil {
      return err
   }
   d, err := movistar.RegisterDevice(g)
   if err != nil {
      return err
   }
   l, err := movistar.InitData(g, d)
   if err != nil {
      return err
   }
   return maya.CacheEncode(a, l)
}
