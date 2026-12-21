# UID2 SDK for C++

The UID 2 Project is subject to Tech Lab IPR’s Policy and is managed by the IAB Tech Lab Addressability Working Group and Privacy & Rearc Commit Group. Please review [the governance rules](https://github.com/IABTechLab/uid2-core/blob/master/Software%20Development%20and%20Release%20Procedures.md).

This SDK simplifies integration with UID2 for those using C++.

## Dependencies

This SDK requires C++ version 11.

Supported platforms:

 - Linux (tested on Ubuntu 22.04)
 - MacOS (tested on macOS 12 Monterey and macOS 13 Ventura)

Supported compilers:

 - clang (tested on versions 12 and 14)
 - gcc (tested on version 11)

Your mileage may vary with other compilers and versions.

Other dependencies:

 - CMake 3.12+
 - OpenSSL 1.1.1+
 - GoogleTest

To set up dependencies on Ubuntu 22.04:

```
sudo ./tools/install-ubuntu-devtools.sh
sudo ./tools/install-ubuntu-deps.sh
```

To set up dependencies on macOS, make sure you have latest xcode installed, then:

```
./tools/install-macos-deps.sh
```

If you want to have clang-14 installed on Mac, run these additional commands:

```
brew install llvm@14
sudo ln -s $(brew --prefix llvm@14)/bin/clang /usr/local/bin/clang-14
sudo ln -s $(brew --prefix llvm@14)/bin/clang++ /usr/local/bin/clang++-14
sudo ln -s $(brew --prefix llvm@14)/bin/clang-format /usr/local/bin/clang-format-14
sudo ln -s $(brew --prefix llvm@14)/bin/clang-tidy /usr/local/bin/clang-tidy-14
```

## Build and Test in CLion Using Docker on Mac OS
Run
```
docker build -t clion/ubuntu/cpp-env:1.0 -f tools/Dockerfile.cpp-env-ubuntu .
```
And [setup a Docker Toolchain in CLion](https://www.jetbrains.com/help/clion/clion-toolchains-in-docker.html)

And you would be able to develop and test within CLion easily.

## Build, Test, Install

To build, run unit tests, and install under the default prefix (`/usr/local`):

```
cd <this directory>
mkdir build
cd build
cmake ..
make
make test
sudo make install
```

You can build a docker image containing the necessary tools and dependencies and then use that to build and test the SDK.

```
docker build -t uid2_client_cpp_devenv .
docker run -it --rm -v "$PWD:$PWD" -u $(id -u ${USER}):$(id -g ${USER}) -w "$PWD" uid2_client_cpp_devenv ./tools/build.sh
# or
./tools/devenv.sh ./tools/build.sh
```

## Usage

For documentation on usage, see the [UID2 SDK for C++ Reference Guide](https://unifiedid.com/docs/sdks/uid2-sdk-ref-cplusplus).

## Example Usage

See [app/example.cpp](app/example.cpp). To run the example application:

```
# ./build/app/example <base-url> <api-key> <secret-key> <advertising-token>
# For example:
./build/app/example https://operator-integ.uidapi.com test-id-reader-key your-secret-key "AgAAAANz...YgSCA=="
```

## Working on codebase

The code is expected to be formatted according to clang-format rules specified at the root of the project.
Most modern IDEs should pick that up automatically. To reformat all the code, run (requires docker):

```
./tools/devenv.sh ./tools/format.sh --fix
```

By default, compiler warnings are treated as errors. To temporarily disable this behavior, set CMake `WARNING_AS_ERROR` option to `OFF`. For example:

```
cmake -DWARNING_AS_ERROR=OFF
```

Additionally the codebase is subject to clang-tidy checks. Some IDEs can pick that up automatically. Otherwise
you can run the checks by running (requires docker):

```
./tools/devenv.sh ./tools/build.sh clang-tidy
```

**Disclaimer**

THE STANDARDS, THE SPECIFICATIONS, THE MEASUREMENT GUIDELINES, AND ANY OTHER MATERIALS OR SERVICES PROVIDED TO OR USED BY YOU HEREUNDER (THE "PRODUCTS AND SERVICES") ARE PROVIDED "AS IS" AND "AS AVAILABLE," AND IAB TECHNOLOGY LABORATORY, INC. ("TECH LAB") MAKES NO WARRANTY WITH RESPECT TO THE SAME AND HEREBY DISCLAIMS ANY AND ALL EXPRESS, IMPLIED, OR STATUTORY WARRANTIES, INCLUDING, WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AVAILABILITY, ERROR-FREE OR UNINTERRUPTED OPERATION, AND ANY WARRANTIES ARISING FROM A COURSE OF DEALING, COURSE OF PERFORMANCE, OR USAGE OF TRADE. TO THE EXTENT THAT TECH LAB MAY NOT AS A MATTER OF APPLICABLE LAW DISCLAIM ANY IMPLIED WARRANTY, THE SCOPE AND DURATION OF SUCH WARRANTY WILL BE THE MINIMUM PERMITTED UNDER SUCH LAW. THE PRODUCTS AND SERVICES DO NOT CONSTITUTE BUSINESS OR LEGAL ADVICE. TECH LAB DOES NOT WARRANT THAT THE PRODUCTS AND SERVICES PROVIDED TO OR USED BY YOU HEREUNDER SHALL CAUSE YOU AND/OR YOUR PRODUCTS OR SERVICES TO BE IN COMPLIANCE WITH ANY APPLICABLE LAWS, REGULATIONS, OR SELF-REGULATORY FRAMEWORKS, AND YOU ARE SOLELY RESPONSIBLE FOR COMPLIANCE WITH THE SAME, INCLUDING, BUT NOT LIMITED TO, DATA PROTECTION LAWS, SUCH AS THE PERSONAL INFORMATION PROTECTION AND ELECTRONIC DOCUMENTS ACT (CANADA), THE DATA PROTECTION DIRECTIVE (EU), THE E-PRIVACY DIRECTIVE (EU), THE GENERAL DATA PROTECTION REGULATION (EU), AND THE E-PRIVACY REGULATION (EU) AS AND WHEN THEY BECOME EFFECTIVE
