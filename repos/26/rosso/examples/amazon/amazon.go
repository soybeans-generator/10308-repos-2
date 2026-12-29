package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amazon"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {BitrateAdaptation: "CBR"},
   {BitrateAdaptation: "CVBR"},
   {Dash: "video=20000000"},
   {DeviceTypeId: "A3NM0WFSU3DLT5"},
   {Do: "complete login"},
   {Do: "dash"},
   {Do: "initiate login"},
   {Do: "playback"},
   {Do: "title"},
   {DynamicRange: "DolbyVision"},
   {DynamicRange: "HDR10"},
   {DynamicRange: "None"},
   {PlayReady: "SL3000 EXPRESS LUCK TECHNOLOGY LIMITED LE-%2A"},
   {Title: "amzn1.dv.gti.af991753-e4cf-4d28-880d-dfca3d1e8d24"},
   {VideoCodec: "H264"},
   {VideoCodec: "H265"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   BitrateAdaptation string
   DeviceTypeId      string
   Do                string
   DynamicRange      string
   VideoCodec        string
   PlayReady         string
   Dash              string
   Title             string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("amazon write")
      log.Print("amazon read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("amazon.txt", configs)
   }
   err := maya.ConfigRead("amazon.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "initiate login":
      return c.do_initiate_login()
   case "complete login":
      return c.do_complete_login()
   case "title":
      return c.do_title()
   case "playback":
      return c.do_playback()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_complete_login() error {
   code_pair := &amazon.CodePair{}
   err := maya.CacheRead(code_pair)
   if err != nil {
      return err
   }
   token_pair, err := amazon.PollRegister(code_pair, c.DeviceTypeId)
   if err != nil {
      return err
   }
   return maya.CacheWrite(token_pair)
}

func (c *config) do_dash() error {
   actor_token := &amazon.ActorToken{}
   err := maya.CacheRead(actor_token)
   if err != nil {
      return err
   }
   metadata := &amazon.PlaybackExperienceMetadata{}
   err = maya.CacheRead(metadata)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   err = maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   // Fetch the license from Amazon
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm: maya.DrmPlayReady,
      License: func(signedRequest []byte) ([]byte, error) {
         return amazon.GetPlayReadyLicense(
            actor_token, metadata, signedRequest, c.DeviceTypeId,
         )
      },
      Device: c.PlayReady,
   })
}

func (c *config) do_initiate_login() error {
   code_pair, err := amazon.CreateCodePair(c.DeviceTypeId)
   if err != nil {
      return fmt.Errorf("failed to create code pair: %v", err)
   }
   fmt.Println(code_pair)
   return maya.CacheWrite(code_pair)
}

func (c *config) do_playback() error {
   var token_pair amazon.TokenPair
   err := maya.CacheRead(&token_pair)
   if err != nil {
      return err
   }
   err = token_pair.Refresh()
   if err != nil {
      return err
   }
   profile, err := amazon.GetPrimaryProfile(&token_pair, c.DeviceTypeId)
   if err != nil {
      return err
   }
   actor_token, err := amazon.GetActorToken(&token_pair, profile, c.DeviceTypeId)
   if err != nil {
      return err
   }
   resource, err := amazon.GetItemDetails(actor_token, c.Title, c.DeviceTypeId)
   if err != nil {
      return err
   }
   metadata, err := resource.GetPlaybackExperienceMetadata()
   if err != nil {
      return err
   }
   playback := amazon.VodPlaybackParams{
      ActorToken:                 actor_token,
      BitrateAdaptation:          c.BitrateAdaptation,
      DRMType:                    "PlayReady",
      DeviceTypeID:               c.DeviceTypeId,
      DynamicRangeFormat:         c.DynamicRange,
      MaxVideoResolution:         "2160p",
      PlaybackExperienceMetadata: metadata,
      TitleId:                    c.Title,
      VideoCodec:                 c.VideoCodec,
   }
   resources, err := playback.Fetch()
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = resources.PlaybackUrl()
   if err != nil {
      return err
   }
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(actor_token)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(metadata)
}

func (c *config) do_title() error {
   resource, err := amazon.GetItemDetails(nil, c.Title, c.DeviceTypeId)
   if err != nil {
      return err
   }
   fmt.Println(resource)
   return nil
}
