###  Spicy Gists
------------------------------------------------------------------------------------------------------------------------------------------------------------------
1: testing a parser against some text input
------------------------------------------------------------------------------------------------------------------------------------------------------------------

``` input
printf '\000\001rfc1350.txt\000octet\000' | spicy-driver tftp.spicy
```
``` output
[$opcode=1, $filename=b"rfc1350.txt", $mode=b"octet"]
```

here, we're using the `print` command probably cuz it supports non-printable chars.
we send `'\000\001rfc1350.txt\000octet\000'` to a pipe into `spicy-driver tftp.spicy`
and the console prints the data that our spicy parser exposes to stdout.

the example spicy code for this parser looks like this 
``` spicy
module TFTP;                         

public type ReadRequest = unit {      
    opcode:   uint16;                 
    filename: bytes &until=b"\x00";   
    mode:     bytes &until=b"\x00";   

    on %done { print self; }          
};
```

the `self` parameter is implicit to every unit in spicy and it's a kvp of all the parsed fields.
the %done hook gets executed any time the parser has finished consuming an input.

------------------------------------------------------------------------------------------------------------------------------------------------------------------
2: spicy-driver batch mode
------------------------------------------------------------------------------------------------------------------------------------------------------------------
batch input mode makes spicy-driver process multiple input flows in parallel to give you an idea how it'd parse
something like a flow in zeek. 

if a zeek was using your parser, it'd somehow determine (maybe via the dpd subsystem?) that a packet should be
sent to your parser. 

the way it works is through this zeek script
https://github.com/zeek/zeek/blob/master/scripts/policy/frameworks/spicy/record-spicy-batch.zeek

the script (like most zeek scripts) works against a pcap trace that you send to zeek and does this:
- identify the transport protocol in each packet from the trace (TCP, UDP or ICMP)
- strips the contents at that layer and shits it into a file.
- names the file batch.data if you didn't give a name parameter to the script

to run you parser against this batch file, you'll need to run spicy-driver with some flags and settings
that help the program know when to pass data to your parser (you're kinda filling in for zeek for this)

-F | --batch-file <path>  Read Spicy batch input from <path>
-P | --parser-alias <alias>=<name>  Add alias name for parser of existing name.


``` input
spicy-driver -F tftp_rrq.dat -P 69/udp%orig=TFTP::ReadRequest tftp.spicy
```

``` output 
[$opcode=1, $filename=b"rfc1350.txt", $mode=b"octet"]
```

as you can see, that -P flag has a little bit more than just the name of our parser. for full details about
what went into the calculus of the argument used, you can see these 2 sections of the spicy docs.

https://docs.zeek.org/projects/spicy/en/latest/toolchain.html#specifying-the-parser-to-use
https://docs.zeek.org/projects/spicy/en/latest/toolchain.html#batch-input

the -P option accepts more than just the parser name (as you can plainly see)

one of the sub-options supported by -P is the <PORT>=<PARSER> option where port is the port number and transport protocol 
(69/udp) in this case.

the parser is just the parser name defined you the .spicy file (the unit) you want to use. you can get the name from the 
file or by running spicy-driver -l tftp.spicy for the names of each parser in the spicy file.

that %orig business is there to tell spicy-driver that we only want to apply our selected parser to flows from the "originating_host"
found in the pcap. this gets pulled out by that script that creates the batch file we're running the parser against. By default, 
the parser will be applied to both directions of all connections that are using that responder port. 

so that's why we have `-P 69/udp%orig=TFTP::ReadRequest`

you can use the -P flag mulitiple times in the command line to pick different parsers and map them like this
