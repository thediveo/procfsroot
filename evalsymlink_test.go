// Copyright 2021 Harald Albrecht.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package procfsroot

import (
	"io/fs"
	"strings"
	"testing/fstest"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var testfs = fstest.MapFS{
	"outofreach.txt":                    {Mode: 0644, Data: []byte("This file must off-limits for symlinks inside /root")},
	"root":                              {Mode: 0770 | fs.ModeDir},
	"root/a":                            {Mode: 0770 | fs.ModeDir},
	"root/a/b.txt":                      {Mode: 0644, Data: []byte("just some text")},
	"root/a/d":                          {Mode: 0770 | fs.ModeDir},
	"root/a/d/dummy.txt":                {Mode: 0644, Data: []byte("better than .gitkeep")},
	"root/relsymlink":                   {Mode: 0777 | fs.ModeSymlink, Data: []byte("a/b.txt")},
	"root/unrooter":                     {Mode: 0770 | fs.ModeDir},
	"root/unrooter/tryingtoleavethebox": {Mode: 0777 | fs.ModeSymlink, Data: []byte("../../outofreach.txt")},
	"proc":                              {Mode: 0770 | fs.ModeDir},
	"proc/self":                         {Mode: 0770 | fs.ModeDir},
	"proc/self/root":                    {Mode: 0777 | fs.ModeSymlink, Data: []byte("../..")},
}

var _ = Describe("evil symlink chasing", Ordered, func() {

	BeforeAll(func() {
		oldslinker := readlinkFS
		DeferCleanup(func() { readlinkFS = oldslinker })
		readlinkFS = testfs
	})

	It("handles simple paths", func() {
		p, err := EvalSymlinks("/a/b.txt", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a/b.txt"))

		p, err = EvalSymlinks("/////a/////b.txt", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a/b.txt"))

		p, err = EvalSymlinks("", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/"))

		p, err = EvalSymlinks("a", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a"))

		Expect(EvalSymlinks("/a/b.txt/c", "/root", EvalFullPath)).
			Error().To(HaveOccurred())

		Expect(EvalSymlinks("/a/zzz/b.txt", "/root", EvalFullPath)).
			Error().To(HaveOccurred())

		p, err = EvalSymlinks("//a//", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a"))
	})

	It("handles . and ..", func() {
		p, err := EvalSymlinks("/./a/./b.txt", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a/b.txt"))

		p, err = EvalSymlinks("/a/../a/b.txt", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a/b.txt"))

		p, err = EvalSymlinks("/a/d/../b.txt", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a/b.txt"))
	})

	It("expects file path elements to exist", func() {
		Expect(EvalSymlinks("/a/zzz/whateverelse", "/root", EvalFullPath)).
			Error().To(HaveOccurred())
	})

	It("optionally accepts missing target", func() {
		Expect(EvalSymlinks("/a/zzz.txt", "/root", EvalFullPath)).
			Error().To(HaveOccurred())

		p, err := EvalSymlinks("/a/zzz.txt", "/root", EvalExceptLast)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a/zzz.txt"))
	})

	It("follows symlinks", func() {
		p, err := EvalSymlinks("/relsymlink", "/root", EvalFullPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(p).To(Equal("/a/b.txt"))
	})

	It("stays inside the wormhole", func() {
		Expect(EvalSymlinks("/../foo", "/root", EvalFullPath)).
			Error().To(MatchError(ContainSubstring("no parent directory")))

		Expect(EvalSymlinks("/a/d/../../../foo", "/root", EvalFullPath)).
			Error().To(MatchError(ContainSubstring("no parent directory")))

		Expect(EvalSymlinks("/unrooter/tryingtoleavethebox", "/root", EvalFullPath)).
			Error().To(MatchError(ContainSubstring("no parent directory")))
	})

	It("doesn't follow endlessly", func() {
		ouroboros := strings.Repeat("/proc/self/root", 256*2)
		Expect(EvalSymlinks(ouroboros, "/proc/self/root", EvalFullPath)).
			Error().To(MatchError(ContainSubstring("too many symlinks")))
	})

})
