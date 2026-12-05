"""The WebGuild Agent: a small background program on a customer's server or computer.

Fixed safety rules: it only makes outbound HTTPS requests (no open ports), it never runs a
command sent by the cloud (settings are data: which services to look at, one local address
to check, a disk level), and it sends numbers, names and yes/no answers, never file
contents, page bodies or logs.
"""
