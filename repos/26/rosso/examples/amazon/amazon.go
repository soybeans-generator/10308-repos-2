package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amazon"
   "fmt"
   "log"
   "os"
)

func cache(name string) string {
   return fmt.Sprintf("41.neocities.org/rosso/provider/amazon.%s.json", name)
}

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Print(err)
   }
}

type client struct {
   settings           maya.FlagBool
   DeviceTypeId       maya.FlagString
   PlayReady          maya.FlagString
   TitleId            maya.FlagString
   bitrate_adaptation maya.FlagString
   complete_login     maya.FlagBool
   dash_id            maya.FlagString
   dynamic_range      maya.FlagString
   initiate_login     maya.FlagBool
   playback           maya.FlagBool
   video_codec        maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/amazon/client"
}

func (c *client) do() error {
   c.bitrate_adaptation = "CVBR"
   c.dynamic_range = "None"
   c.video_codec = "H264"

   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "device-type-id", Value: &c.DeviceTypeId},
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "initiate-login", Value: &c.initiate_login},
      {Name: "complete-login", Value: &c.complete_login},
      {Name: "title-id", Value: &c.TitleId},
      {Name: "playback", Value: &c.playback},
      {
         Name:  "bitrate-adaptation",
         Value: &c.bitrate_adaptation,
         Usage: "CVBR CBR",
         Needs: []string{"playback"},
      },
      {
         Name:  "dynamic-range",
         Value: &c.dynamic_range,
         Usage: "None HDR10 DolbyVision",
         Needs: []string{"playback"},
      },
      {
         Name:  "video-codec",
         Value: &c.video_codec,
         Usage: "H264 H265",
         Needs: []string{"playback"},
      },
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case c.DeviceTypeId != "":
      return maya.CacheEncode(c)
   case c.PlayReady != "":
      return maya.CacheEncode(c)
   case bool(c.initiate_login):
      return c.do_initiate_login()
   case bool(c.complete_login):
      return c.do_complete_login()
   case c.TitleId != "":
      return c.do_title_id()
   case bool(c.playback):
      return c.do_playback()
   case c.dash_id != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "amazon")
}

func (c *client) do_complete_login() error {
   var code_pair amazon.CodePair
   err := maya.CacheDecode(c, &code_pair)
   if err != nil {
      return err
   }
   tokenPair, err := amazon.PollRegister(
      &code_pair, string(c.DeviceTypeId),
   )
   if err != nil {
      return fmt.Errorf("login incomplete or failed: %v", err)
   }
   return maya.CacheEncode(tokenPair)
}

func (c *client) do_dash_id() error {
   var (
      actor_token amazon.ActorToken
      manifest    maya.Manifest
      metadata    amazon.PlaybackExperienceMetadata
   )
   err := maya.CacheDecode(&actor_token, c, &manifest, &metadata)
   if err != nil {
      return err
   }
   // Fetch the license from Amazon
   license := func(signedRequest []byte) ([]byte, error) {
      return amazon.GetPlayReadyLicense(
         &actor_token,
         &metadata,
         signedRequest,
         string(c.DeviceTypeId),
      )
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: license,
   })
}

func (c *client) do_initiate_login() error {
   err := maya.CacheDecode(c)
   if err != nil {
      return err
   }
   codes, err := amazon.CreateCodePair(string(c.DeviceTypeId))
   if err != nil {
      return fmt.Errorf("failed to create code pair: %v", err)
   }
   fmt.Println(codes)
   return maya.CacheEncode(codes)
}

func (c *client) do_playback() error {
   var token_pair amazon.TokenPair
   err := maya.CacheDecode(c, &token_pair)
   if err != nil {
      return err
   }
   if err = token_pair.Refresh(); err != nil {
      return err
   }
   profile, err := amazon.GetPrimaryProfile(&token_pair, string(c.DeviceTypeId))
   if err != nil {
      return fmt.Errorf("failed to get primary profile: %v", err)
   }
   actor_token, err := amazon.GetActorToken(
      &token_pair, profile, string(c.DeviceTypeId),
   )
   if err != nil {
      return fmt.Errorf("failed to get actor token: %v", err)
   }
   resource, err := amazon.GetItemDetails(
      actor_token, string(c.TitleId), string(c.DeviceTypeId),
   )
   if err != nil {
      return err
   }
   metadata, err := resource.GetPlaybackExperienceMetadata()
   if err != nil {
      return err
   }
   playback := amazon.VodPlaybackParams{
      DRMType:                    "PlayReady",
      MaxVideoResolution:         "2160p",
      BitrateAdaptation:          string(c.bitrate_adaptation),
      DynamicRangeFormat:         string(c.dynamic_range),
      VideoCodec:                 string(c.video_codec),
      DeviceTypeID:               string(c.DeviceTypeId),
      TitleId:                    string(c.TitleId),
      ActorToken:                 actor_token,
      PlaybackExperienceMetadata: metadata,
   }
   resources, err := playback.Fetch()
   if err != nil {
      return fmt.Errorf("failed to get VOD playback resources: %v", err)
   }
   for i, subtitle := range resources.SubtitleUrls() {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&subtitle)
   }
   var manifest maya.Manifest
   manifest.Url, err = resources.PlaybackUrl()
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(actor_token, &manifest, metadata)
}

func (c *client) do_title_id() error {
   err := maya.CacheDecode(c)
   if err != nil {
      return err
   }
   resource, err := amazon.GetItemDetails(
      nil, string(c.TitleId), string(c.DeviceTypeId),
   )
   if err != nil {
      return err
   }
   fmt.Println(resource)
   return maya.CacheEncode(c)
}

func (*ActorToken) Cache() string {
   return cache("ActorToken")
}

func (*CodePair) Cache() string {
   return cache("CodePair")
}

func (*PlaybackExperienceMetadata) Cache() string {
   return cache("PlaybackExperienceMetadata")
}

func (*TokenPair) Cache() string {
   return cache("TokenPair")
}
