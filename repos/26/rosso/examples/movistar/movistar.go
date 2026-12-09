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
   config   maya.FlagBool
   content  maya.FlagString
   dashID   maya.FlagString
   email    maya.FlagString
   password maya.FlagString
}

func (*client) CachePath() string { return "rosso/examples/movistar/client" }

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := c.cache.Decode(c); err != nil && !os.IsNotExist(err) {
      return err
   }
   flags := maya.FlagSet{
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "config", Value: &c.config},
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
      return c.cache.Encode(c)
   case flags.IsSet(&c.config):
      return c.do_config()
   case c.email != "":
      return c.do_email_password()
   case c.content != "":
      return c.do_content()
   case c.dashID != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "movistar")
}

// do_config refetches the consumer-key source. Run it, then --email/--password,
// after a release rotates the keys.
func (c *client) do_config() error {
   config, err := movistar.FetchConfig()
   if err != nil {
      return err
   }
   return c.cache.Encode(config)
}

func (c *client) do_content() error {
   var (
      s movistar.Session
      a movistar.Account
      l movistar.Login
   )
   if err := c.cache.Decode(&s, &a, &l); err != nil {
      return err
   }
   t, err := s.Ficha(string(c.content))
   if err != nil {
      return err
   }
   tcdn, err := s.CdnToken(&a, &l)
   if err != nil {
      return err
   }
   manifest, err := maya.DashList(t.Manifest, map[string]string{"x-tcdn-token": tcdn})
   if err != nil {
      return err
   }
   return c.cache.Encode(manifest, t)
}

func (c *client) do_dash_id() error {
   var (
      s        movistar.Session
      a        movistar.Account
      l        movistar.Login
      manifest maya.Manifest
      t        movistar.Track
   )
   if err := c.cache.Decode(&s, &a, &l, &manifest, &t); err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dashID), &maya.Options{
      Device: string(c.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         auth, err := s.ContentToken(&l, &t)
         if err != nil {
            return nil, err
         }
         return s.License(auth, body)
      },
   })
}

func (c *client) do_email_password() error {
   var config movistar.Config
   if err := c.cache.Decode(&config); err != nil {
      return err
   }
   s, err := config.Session()
   if err != nil {
      return err
   }
   g, err := s.Grant(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   a, err := s.AccountInfo(g)
   if err != nil {
      return err
   }
   d, err := s.RegisterDevice(g)
   if err != nil {
      return err
   }
   l, err := s.InitData(g, d)
   if err != nil {
      return err
   }
   return c.cache.Encode(s, a, l)
}
