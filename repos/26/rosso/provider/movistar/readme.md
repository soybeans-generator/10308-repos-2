# movistar

1. contratar.movistarplus.es
2. email
3. create your account
4. repeat mail
5. password
6. next
7. film and series
8. continue on payment
9. bank card
10. ENABLE JAVASCRIPT
11. card number
12. MM/AA
13. CVV
14. pagar

privacy.com:
We don't support this merchant because of high rates of abuse

wise.com:
works

## phone

https://apkmirror.com/apk/movistar-espana/movistar-2

create Pixel 5, Android 11 device. install system certificate

~~~
emulator -avd Pixel_5 -http-proxy http://127.0.0.1:8080 -no-snapshot-load
~~~

then:

~~~
adb install-multiple (Get-ChildItem *.apk)
~~~

then:

~~~
adb shell pm clear es.plus.yomvi 
~~~

then:

~~~
adb shell input text HELLO
~~~

then:

~~~
adb shell am force-stop es.plus.yomvi 
~~~

1. Make sure Proton VPN is **connected**.
2. **Fully kill** the emulator — don't just close the window. Open Task Manager
   and end `qemu-system-x86_64.exe` (and `emulator.exe` if it's there).
3. Start the emulator again from Device Manager → **Cold Boot Now**.
