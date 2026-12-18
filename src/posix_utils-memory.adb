--  SPDX-License-Identifier: 0BSD

with Interfaces.C;
with System;

package body Posix_Utils.Memory is

   use type Interfaces.C.size_t;

   procedure C_Memset
     (Ptr : System.Address;
      Val : Interfaces.C.int;
      Len : Interfaces.C.size_t)
     with Import, Convention => C, External_Name => "memset";

   procedure C_Explicit_Bzero
     (Ptr : System.Address;
      Len : Interfaces.C.size_t)
     with Import, Convention => C, External_Name => "pu_explicit_bzero";

   function C_Mallopt
     (Opt_Index : Interfaces.C.int;
      Value     : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_mallopt";

   function C_Malloc_Trim (Pad : Interfaces.C.size_t) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_malloc_trim";

   package body Operations is

      procedure Memset (Obj : in out Object_Type; Value : Interfaces.Unsigned_8) is
         Byte_Size : constant Interfaces.C.size_t :=
           Interfaces.C.size_t (Obj'Size / System.Storage_Unit);
      begin
         if Byte_Size > 0 then
            C_Memset
              (Ptr => Obj'Address,
               Val => Interfaces.C.int (Value),
               Len => Byte_Size);
         end if;
      end Memset;

      procedure Zero (Obj : in out Object_Type) is
      begin
         Memset (Obj, 0);
      end Zero;

      procedure Secure_Zero (Obj : in out Object_Type) is
         Byte_Size : constant Interfaces.C.size_t :=
           Interfaces.C.size_t (Obj'Size / System.Storage_Unit);
      begin
         if Byte_Size > 0 then
            C_Explicit_Bzero
              (Ptr => Obj'Address,
               Len => Byte_Size);
         end if;
      end Secure_Zero;

   end Operations;

   package body Malloc is

      use type Interfaces.C.int;

      function Set_Option (Option : Mallopt_Option; Value : Integer) return Boolean is
         Index : constant Interfaces.C.int := Mallopt_Option'Pos (Option);
      begin
         return C_Mallopt (Index, Interfaces.C.int (Value)) /= 0;
      end Set_Option;

      function Trim (Pad : Natural := 0) return Boolean is
      begin
         return C_Malloc_Trim (Interfaces.C.size_t (Pad)) /= 0;
      end Trim;

   end Malloc;

end Posix_Utils.Memory;
