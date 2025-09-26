rule hello_yara {
              strings:
                  $string1 = "sync"
              condition:
                  $string1
          }
