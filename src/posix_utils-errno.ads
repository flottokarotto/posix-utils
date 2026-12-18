--  SPDX-License-Identifier: 0BSD

with Interfaces.C;

--  Thread-safe access to errno and error message formatting via POSIX strerror_r.
package Posix_Utils.Errno is

   type Error_Number is new Interfaces.C.int;

   function Last_Error return Error_Number;
   procedure Set_Error (Code : Error_Number);

   function Is_Would_Block (Code : Error_Number) return Boolean;

   function Error_Message (Code : Error_Number) return String;
   function Last_Error_Message return String;
   function Format_Error (Context : String; Code : Error_Number := Last_Error) return String;

end Posix_Utils.Errno;
