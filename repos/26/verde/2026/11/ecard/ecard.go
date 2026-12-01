package main

import (
   "errors"
   "flag"
   "fmt"
   "io"
   "net/http"
   "net/url"
   "os"
)

func doECardRegister(lastName, street, postal string) error {
   if lastName == "" || street == "" || postal == "" {
      return errors.New("lastName, street, and postal are required")
   }

   client := &http.Client{}

   reqURL := &url.URL{
      Scheme: "https",
      Host:   "ecard.quipugroup.net",
      Path:   "/ecardserver.php",
   }

   q := url.Values{}
   q.Add("dataType", "json")
   q.Add("eCARDAdult", "true")
   q.Add("language", "en")
   q.Add("libraryID", "15")
   q.Add("libraryKey", "d90786c849f963da7f60ac5c70776d95")
   q.Add("method", "register")
   q.Add("eCARDMailingSame", "true")
   q.Add("eCARDNotificationPreference", "EMAIL")
   q.Add("eCARDSMSChoiceBill", "false")
   q.Add("eCARDStateResidence", "TX")
   q.Add("eCARDDOBYear", "2000")
   q.Add("eCARDDOBMonth", "1")
   q.Add("eCARDDOBDay", "1")
   q.Add("eCARDPassword", "1234")
   q.Add("eCARDAltID", "21098765")

   q.Add("eCARDLastName", lastName)
   q.Add("eCARDStreetResidence", street)
   q.Add("eCARDPostalCodeResidence", postal)

   reqURL.RawQuery = q.Encode()

   req, err := http.NewRequest("GET", reqURL.String(), nil)
   if err != nil {
      return fmt.Errorf("build request: %w", err)
   }
   req.Header.Add("Referer", "https://houstonlibrary.org/")

   resp, err := client.Do(req)
   if err != nil {
      return fmt.Errorf("do request: %w", err)
   }
   defer resp.Body.Close()

   body, err := io.ReadAll(resp.Body)
   if err != nil {
      return fmt.Errorf("read body: %w", err)
   }

   if _, err := os.Stdout.Write(body); err != nil {
      return fmt.Errorf("write stdout: %w", err)
   }

   if resp.StatusCode < 200 || resp.StatusCode > 299 {
      return fmt.Errorf("unexpected status %s: %s", resp.Status, body)
   }

   return nil
}

func main() {
   lastName := flag.String("L", "", "eCARDLastName")
   street := flag.String("S", "", "eCARDStreetResidence")
   postal := flag.String("P", "", "eCARDPostalCodeResidence")
   flag.Parse()

   if err := doECardRegister(*lastName, *street, *postal); err != nil {
      fmt.Fprintln(os.Stderr, "error:", err)
      os.Exit(1)
   }
}
