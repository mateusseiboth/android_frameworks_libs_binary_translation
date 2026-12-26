/*
 * Copyright (C) 2018 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "berberis/kernel_api/sys_prctl_emulation.h"

#include <linux/prctl.h>
#include <sys/prctl.h>

#include <cerrno>

#include "berberis/base/tracing.h"

namespace berberis {

int PrctlForGuest(int option,
                  unsigned long arg2,
                  unsigned long arg3,
                  unsigned long arg4,
                  unsigned long arg5) {
  if (option == PR_SET_SECCOMP) {
    // Same reasoning as RunGuestSyscall___NR_seccomp: neither seccomp mode can work under
    // translation, so answer like a kernel without seccomp support.
    TRACE("PR_SET_SECCOMP mode %lu is not supported for guest code", arg2);
    errno = EINVAL;
    return -1;
  }

  return prctl(option, arg2, arg3, arg4, arg5);
}

}  // namespace berberis
