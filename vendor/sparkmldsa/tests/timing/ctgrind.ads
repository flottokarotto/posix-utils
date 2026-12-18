with Interfaces.C;
with System;

package Ctgrind is
   procedure Make_Undefined
     (Addr : System.Address;
      Size : Interfaces.C.size_t)
     with Import, Convention => C,
          External_Name => "ctgrind_make_undefined";

   procedure Make_Defined
     (Addr : System.Address;
      Size : Interfaces.C.size_t)
     with Import, Convention => C,
          External_Name => "ctgrind_make_defined";

   procedure Use_Output
     (Addr : System.Address;
      Size : Interfaces.C.size_t)
     with Import, Convention => C,
          External_Name => "ctgrind_use";
end Ctgrind;
