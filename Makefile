// Written by Steven R. Brandt
// SPDX-License-Identifier: BSD-3-Clause
test: test_seccomp test_landlock
	./test_seccomp
	./test_landlock

test_seccomp: test_seccomp.o seccompme.o
	$(CXX) $(CXXFLAGS) -o test_seccomp test_seccomp.o seccompme.o -lseccomp

test_landlock: test_landlock.o landlockme.o
	$(CXX) $(CXXFLAGS) -o test_landlock test_landlock.o landlockme.o 

clean:
	rm -f *.o test_landlock test_seccomp
