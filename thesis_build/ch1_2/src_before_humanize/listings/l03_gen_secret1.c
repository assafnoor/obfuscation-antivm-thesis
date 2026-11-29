void SECRET_1(unsigned long input[1] , unsigned long output[1] )
{
  unsigned long localStaticState[4] ;

  {
  localStaticState[0UL] = input[0UL] + 252205722UL;
  localStaticState[1UL] = input[0UL] * 677729128UL + localStaticState[0UL]
      * 935515513UL;
  localStaticState[2UL] = input[0UL] + localStaticState[0UL] * localStaticState[1UL];
  localStaticState[3UL] = (input[0UL] | 861771095UL) - (localStaticState[0UL]
      + localStaticState[1UL] * 263866500UL);
  if ((localStaticState[0UL] & 16UL) >> 4UL) {
    if ((localStaticState[3UL] & 16UL) >> 4UL) {
      if ((localStaticState[2UL] & 16UL) >> 4UL) {
        localStaticState[(int )localStaticState[2UL] % 4UL] = localStaticState[3UL]
            + localStaticState[(int )localStaticState[0UL] % 4UL];
      } else {
        localStaticState[3UL] = localStaticState[(int )localStaticState[0UL] % 4UL]
            * localStaticState[0UL];
      }
    } else
    if ((localStaticState[2UL] & 8UL) >> 3UL) {
      localStaticState[(int )localStaticState[0UL] % 4UL]
          *= localStaticState[(int )localStaticState[0UL] % 4UL];
    } else {
      localStaticState[1UL] = localStaticState[2UL]
          + localStaticState[(int )localStaticState[1UL] % 4UL];
    }
  }
  output[0UL] = (localStaticState[0UL] + localStaticState[1UL])
      + (localStaticState[2UL] - localStaticState[3UL]);
}
}
