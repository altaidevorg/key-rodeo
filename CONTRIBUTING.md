# Contributing to Key Rodeo

Start with a small, synthetic fixture and the specific behavior you want to change. A useful contribution shows the scan result before and after the change. For a protocol rule, link to the standard or vendor behavior and include the profile and product version you tested.

Run the test suite and the bundled demo from the repository root.

```sh
python3 -B -m unittest discover -s tests -v
./key-rodeo demo
```

Use generated certificates, dummy keys and fabricated metadata in fixtures. Keep production configuration, customer data and unredacted scans out of issues and pull requests. Send security-sensitive findings through the process in [SECURITY.md](SECURITY.md).
