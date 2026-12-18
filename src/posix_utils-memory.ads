--  SPDX-License-Identifier: 0BSD

with Interfaces;

--  Low-level memory operations and glibc malloc tuning (without implicit background tasks).
package Posix_Utils.Memory is

   generic
      type Object_Type is private;
   package Operations is
      procedure Memset (Obj : in out Object_Type; Value : Interfaces.Unsigned_8);
      procedure Zero (Obj : in out Object_Type);
      procedure Secure_Zero (Obj : in out Object_Type);
   end Operations;

   package Malloc is
      type Mallopt_Option is
        (Trim_Threshold,
         Top_Pad,
         Mmap_Threshold,
         Mmap_Max,
         Check_Action,
         Perturb,
         Arena_Test,
         Arena_Max,
         Mxfast);

      function Set_Option (Option : Mallopt_Option; Value : Integer) return Boolean;
      function Trim (Pad : Natural := 0) return Boolean;
   end Malloc;

end Posix_Utils.Memory;
