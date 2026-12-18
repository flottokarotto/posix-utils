--  Planted-leak negative control for dudect: MUST exceed threshold (exit 1).
with Interfaces; use Interfaces;
with Dudect_Helpers;

procedure Dudect_Negative_Control is
   Secret : Unsigned_8 := 0;
   pragma Volatile (Secret);
   Sink   : Unsigned_64 := 1;
   pragma Volatile (Sink);

   procedure Prepare (Second : Boolean) is
   begin
      Secret := (if Second then 255 else 0);
   end Prepare;

   procedure Subject is
      Acc : Unsigned_64 := Sink;
   begin
      if Secret /= 0 then
         for I in 1 .. 500 loop
            Acc := Acc xor Shift_Left (Acc, 13);
            Acc := Acc xor Shift_Right (Acc, 7);
            Acc := Acc xor Shift_Left (Acc, 17);
            Sink := Acc;
         end loop;
      end if;
      Sink := Sink xor Acc;
   end Subject;
begin
   Dudect_Helpers.Time_Test
     ("dudect_negative_control (canary, MUST detect leak)",
      Prepare'Access, Subject'Access, N => 2_000);
end Dudect_Negative_Control;
