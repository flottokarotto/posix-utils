--  Negative control for ctgrind: deliberate secret-dependent branch AND
--  secret-indexed table lookup MUST trigger Valgrind memcheck.
with Ada.Text_IO;  use Ada.Text_IO;
with Interfaces;   use Interfaces;
with Interfaces.C;
with MLDSA;        use MLDSA;
with Ctgrind;

procedure Ct_Negative_Control is
   Secret : Bytes_32 := [others => 16#42#];
   Sink   : Natural  := 0;

   type Table_Type is array (0 .. 255) of Natural;
   Lookup_Table : constant Table_Type := [for I in 0 .. 255 => (I * 7 + 3) mod 251];

   procedure Leaky (K : Bytes_32; Acc : in out Natural)
     with No_Inline;

   procedure Leaky (K : Bytes_32; Acc : in out Natural) is
      Idx : constant Natural := Natural (K (0));
   begin
      if K (0) > 127 then
         Acc := Acc + 1;
         Put_Line ("canary: high");
      else
         Acc := Acc + 2;
         Put_Line ("canary: low");
      end if;
      Acc := Acc + Lookup_Table (Idx);
   end Leaky;
begin
   Ctgrind.Make_Undefined (Secret'Address, Interfaces.C.size_t (Secret'Length));
   Leaky (Secret, Sink);
   Ctgrind.Make_Defined (Sink'Address, Interfaces.C.size_t (Sink'Size / 8));
   Ctgrind.Use_Output (Sink'Address, Interfaces.C.size_t (Sink'Size / 8));
end Ct_Negative_Control;
