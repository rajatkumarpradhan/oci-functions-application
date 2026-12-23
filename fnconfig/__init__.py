"""fnconfig - audit an OCI Functions application before it takes traffic.

The audit reads an application inventory as JSON: the subnets it runs in and
each function's image, memory, timeout, concurrency and configuration. It
reports the settings the service would reject, the ones that leak secrets into
plain configuration, and the ones that make a cold start hurt. Nothing here
calls the OCI API.
"""

__version__ = "1.0.0"
