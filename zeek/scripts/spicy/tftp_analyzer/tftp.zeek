# define a scheduling function that calls the builtin function provided by zeek's "Analyzer" framework
# called "Analyzer::shedule_analyzer". the documentation for this function can be seen here. 
# https://docs.zeek.org/en/lts/scripts/base/frameworks/analyzer/main.zeek.html#id-Analyzer::schedule_analyzer
# it's part of the base framework's "analyzer" module.
# our function will take the "id.resp_h, id.orig_h, id.orig_p" from the "connection" named "c" supplied by the 
# tftp::read_request and tftp::tftp::write_request events whenever they are raised in our script by the parser.
# with as timeout of 1 minute.


# this is needed for the tftp analyzer because the way the protocol works
# is that it starts with a read/write request on a well known port (69) coming from the "id.orig_h" host and then
# is followed up by a new connection across ephemeral ports. the exact mechanics of this connection setup are explained
# in section 4 of the tftp RFC document https://datatracker.ietf.org/doc/html/rfc1350#section-4

# in simple terms, a tftp read or write request out over 69 (the well known tftp port) as the destination port.
# and a "TID" (randomly generated number in range of ephemeral ports) as the source port
# the responding host "server" generates it's own TID and connects back to the host that initiated the read/write request
# with it's own TID as the source port and the "client" host's TID as the destination port.

function schedule_tftp_analyzer(id: conn_id)
{
   Analyzer::schedule_analyzer(id$resp_h, id$orig_h, id$orig_p, Analyzer::ANALYZER_SPICY_TFTP, 1min);
}

# whenever a read_request is parsed, print it's connection record, is_orig, filename and mode fields
# then schedule the analyzer to follow the next connection from the responding host.
event tftp::read_request(c: connection, is_orig: bool, filename: string, mode: string)
{
    print "TFTP read request", c$id, is_orig, filename, mode;
    schedule_tftp_analyzer(c$id);
}

# whenever a write_request is parsed, print it's connection record, is_orig, filename and mode fields
# then schedule the analyzer to follow the next connection from the responding host.
event tftp::write_request(c: connection, is_orig: bool, filename: string, mode: string)
{
    print "TFTP write request", c$id, is_orig, filename, mode;
    schedule_tftp_analyzer(c$id);
}

# just print the contents of data, ack or error units returned by their respective parser units.
event tftp::data(c: connection, is_orig: bool, block_num: int, data: string)
{
    print "TFTP data", c$id, is_orig, block_num, data;
}
event tftp::ack(c: connection, is_orig: bool, ack_num: int)
{
    print "TFTP ack", c$id, is_orig, ack_num;
}
event tftp::error(c: connection, is_orig: bool, error_code: int, error_message: string)
{
    print "TFTP error", c$id, is_orig, error_code, error_message;
}