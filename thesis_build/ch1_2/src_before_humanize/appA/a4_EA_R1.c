void SECRET_1(unsigned long *input , unsigned long *output ) 
{ 
  unsigned long localStaticState[4] ;
  unsigned int _induction1_0_4 ;
  unsigned int _index0_25 ;

  {
  {
  localStaticState[0UL] = ((~ *(input + 0UL) & 790015903UL) + (*(input + 0UL) & ~ 790015903UL)) + 2UL * (*(input + 0UL) & 790015903UL);
  localStaticState[1UL] = (*(input + 0UL) ^ 416007498UL) - ((~ *(input + 0UL) & 416007498UL) << 1UL);
  localStaticState[2UL] = ((*(input + 0UL) ^ localStaticState[0UL]) + 2UL * (~ *(input + 0UL) | localStaticState[0UL])) + 18446744073709551614UL * ~ *(input + 0UL);
  localStaticState[3UL] = ((*(input + 0UL) ^ 287693057UL) & ~ 1626585122UL) + 1626585122UL;
  _induction1_0_4 = 0U;
  _index0_25 = 0U;
  }
  while ((int )((((~ ((unsigned long )_index0_25) & 26UL) | ((~ ((unsigned long )_index0_25) | 26UL) & ((unsigned long )_index0_25 - 26UL))) >> 63UL) & 1UL)) {
    {
    _induction1_0_4 = (unsigned int )(((unsigned long )_induction1_0_4 + 1UL) % 4UL);
    _index0_25 = (unsigned int )((unsigned long )_index0_25 + 2UL);
    }
  }
  *(output + 0UL) = ((~ (localStaticState[0UL] + localStaticState[1UL]) | localStaticState[2UL] * localStaticState[3UL]) + ((localStaticState[0UL] + localStaticState[1UL]) & ~ (localStaticState[2UL] * localStaticState[3UL]))) + - (~ ((localStaticState[0UL] + localStaticState[1UL]) ^ localStaticState[2UL] * localStaticState[3UL]));
  return;
}
}
