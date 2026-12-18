--  SPDX-License-Identifier: 0BSD

with GNAT.OS_Lib;
with System;

package body Posix_Utils.Errno is

   use type Interfaces.C.int;

   procedure C_Set_Errno (Err : Interfaces.C.int)
     with Import, Convention => C, External_Name => "pu_set_errno";

   function C_Is_Would_Block (Err : Interfaces.C.int) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_is_would_block";

   function C_Strerror_R
     (Errnum : Interfaces.C.int;
      Buf    : System.Address;
      Buflen : Interfaces.C.size_t) return Interfaces.C.int
     with Import, Convention => C, External_Name => "pu_strerror_r";

   function Last_Error return Error_Number is
   begin
      return Error_Number (GNAT.OS_Lib.Errno);
   end Last_Error;

   procedure Set_Error (Code : Error_Number) is
   begin
      C_Set_Errno (Interfaces.C.int (Code));
   end Set_Error;

   function Is_Would_Block (Code : Error_Number) return Boolean is
   begin
      return C_Is_Would_Block (Interfaces.C.int (Code)) /= 0;
   end Is_Would_Block;

   function Error_Message (Code : Error_Number) return String is
      Buffer : aliased Interfaces.C.char_array (1 .. 512) := [others => Interfaces.C.nul];
      Status : constant Interfaces.C.int :=
        C_Strerror_R
          (Errnum => Interfaces.C.int (Code),
           Buf    => Buffer (Buffer'First)'Address,
           Buflen => Buffer'Length);
   begin
      if Status /= 0 then
         return "Unknown error (" & Interfaces.C.int'Image (Interfaces.C.int (Code)) & ")";
      end if;

      return Interfaces.C.To_Ada (Buffer, Trim_Nul => True);
   end Error_Message;

   function Last_Error_Message return String is
   begin
      return Error_Message (Last_Error);
   end Last_Error_Message;

   function Format_Error
     (Context : String;
      Code    : Error_Number := Last_Error) return String
   is
      Img : constant String := Error_Number'Image (Code);
      Trimmed : constant String :=
        (if Img'Length > 0 and then Img (Img'First) = ' '
         then Img (Img'First + 1 .. Img'Last)
         else Img);
   begin
      return Context & " (errno=" & Trimmed & ": " & Error_Message (Code) & ")";
   end Format_Error;

end Posix_Utils.Errno;
